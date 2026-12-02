/* ==========================================================================
   How It Works — Flowscape-Inspired Interactive Presentation Engine
   4 Scenarios:
     1. workflow  — End-to-End PQC & CBOM Workflow (5-step walkthrough)
     2. probing   — 3-Level PQC Policy Probing (live target simulator)
     3. discovery — XC Recon Discovery (XC Recon BYOK vs Built-in Fast Recon Soon)
     4. nist      — NIST Quantum Security Levels (CycloneDX v1.6 nistQuantumSecurityLevel)
   ========================================================================== */
(function () {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";

  const COLORS = {
    blue: "#0071E3",
    green: "#16A34A",
    yellow: "#CA8A04",
    orange: "#EA580C",
    amber: "#D97706",
    red: "#E4002B",
    purple: "#7C3AED",
    teal: "#0D9488",
    slate: "#64748B"
  };

  /* ------------------------------------------------------------------------
     Scenario Data & Storytelling Definitions (English Only)
     ------------------------------------------------------------------------ */
  const WORKFLOW_STEPS = [
    {
      id: "input",
      shortLabel: "1. Input & Discovery",
      kicker: "STEP 1 OF 5 · ASSET ENTRY",
      title: "Direct FQDN / IP (+ Custom Ports) or XC Recon",
      accent: "blue",
      nodes: ["wf-direct", "wf-recon"],
      flows: ["wf-f1", "wf-f2"],
      paragraphs: [
        "Start inside <code>Generate CBOM</code> by entering one or more <strong>FQDNs or IP addresses</strong> with custom TLS port(s) (default <code>443</code>, or any port such as <code>8443</code>), or switch to <strong>XC Recon</strong> to discover subdomains automatically.",
        "IP literals automatically use RFC 6066 <code>-noservername</code> so internal or F5 BIG-IP lab VIPs scan cleanly alongside public domains."
      ],
      calloutLabel: "KEY CAPABILITY",
      callout: "Supports single or multi-port scanning (e.g. 443, 8443) and batch submissions up to 5,000 endpoints per run."
    },
    {
      id: "probe",
      shortLabel: "2. Parallel PQC Probe",
      kicker: "STEP 2 OF 5 · ACTIVE HANDSHAKE",
      title: "ML-KEM Hybrid & TLS 1.0–1.3 Probing",
      accent: "green",
      nodes: ["wf-queue", "wf-engine", "wf-target"],
      flows: ["wf-f3", "wf-f4"],
      paragraphs: [
        "Submitted targets enter a concurrent background queue powered by <strong>6 parallel workers</strong> so hundreds of endpoints and custom ports complete rapidly without blocking the workspace.",
        "Powered by <strong>OpenSSL 3.5.7 + liboqs / oqsprovider</strong>, the engine transmits genuine Post-Quantum hybrid key shares (<code>X25519MLKEM768</code>, <code>SecP256r1MLKEM768</code>, <code>SecP384r1MLKEM1024</code>), detects exact classical groups (<code>X25519</code>, <code>P-256</code>, <code>P-384</code>), and probes <strong>TLS 1.0, 1.1, 1.2, and 1.3</strong> in parallel to flag deprecated protocols."
      ],
      calloutLabel: "ACTIVE VERIFICATION",
      callout: "Performs active TLS 1.0–1.3 and ML-KEM handshakes plus full X.509 certificate and subject public-key inspection."
    },
    {
      id: "policy",
      shortLabel: "3. Policy Classification",
      kicker: "STEP 3 OF 5 · 3-LEVEL DETECTION",
      title: "Distinguishing 4 Real PQC Server Policies",
      accent: "yellow",
      nodes: ["wf-engine", "wf-target", "wf-policy"],
      flows: ["wf-f5", "wf-f6"],
      paragraphs: [
        "A server that accepts PQC may still default to classical ECDHE for typical browsers. Our engine executes up to <strong>3 targeted TLS probes</strong> to detect whether the server enforces or prioritizes PQC.",
        "Each endpoint is classified into one of four levels: <strong>PQC only</strong> (Green), <strong>PQC first (legacy fallback)</strong> (Yellow), <strong>Client-driven PQC</strong> (Orange), or <strong>Classical Only</strong> (Red)."
      ],
      calloutLabel: "WHY THIS MATTERS",
      callout: "Detects HelloRetryRequest (HRR) server priority — switch to Scenario 2 to simulate all 4 policies live."
    },
    {
      id: "inventory",
      shortLabel: "4. Asset Inventory",
      kicker: "STEP 4 OF 5 · CRYPTOGRAPHIC INVENTORY",
      title: "Root-Domain Grouping, NIST Levels & Filters",
      accent: "blue",
      nodes: ["wf-engine", "wf-inventory"],
      flows: ["wf-f7"],
      paragraphs: [
        "Every completed assessment is grouped by <strong>Root Domain</strong> inside <code>Asset Inventory</code> — displaying per-port <strong>TLS 1.0–1.3 chips</strong> (red warnings on deprecated TLS 1.0/1.1) and each endpoint's <strong>NIST Quantum Level</strong> badge.",
        "Use the hierarchical <strong>Inventory Filter</strong> in the left sidebar to inspect <code>Show All</code>, all <code>PQC</code> endpoints, or drill into <code>PQC only</code>, <code>PQC first (legacy fallback)</code>, <code>Client-driven PQC</code>, and <code>Classical Only</code>."
      ],
      calloutLabel: "ENTERPRISE VISIBILITY",
      callout: "Switch to Tab 4 (NIST Quantum Levels) for an interactive breakdown of nistQuantumSecurityLevel (0–5)."
    },
    {
      id: "deliverables",
      shortLabel: "5. CBOM 1.6 & Report",
      kicker: "STEP 5 OF 5 · AUDIT-READY OUTPUT",
      title: "Level-2 CycloneDX 1.6 CBOM & Report",
      accent: "purple",
      nodes: ["wf-inventory", "wf-cbom", "wf-pdf"],
      flows: ["wf-f8", "wf-f9"],
      paragraphs: [
        "Export schema-validated <strong>CycloneDX v1.6 CBOM JSON</strong> covering all <strong>4 official asset types</strong>: <code>protocol</code> (TLS 1.0–1.3 + <code>cipherSuites</code>), <code>algorithm</code> (with official <strong>OIDs</strong>, <code>classicalSecurityLevel</code>, and <code>nistQuantumSecurityLevel</code>), X.509 <code>certificate</code>, and <code>related-crypto-material</code> (subject public key).",
        "Click <strong>Download Report</strong> to generate presentation-ready English A4 PDF reports with PQC readiness, NIST Quantum Levels, and deprecated TLS 1.0/1.1 exposure."
      ],
      calloutLabel: "ECOSYSTEM INTEROPERABILITY",
      callout: "Zero-warning CycloneDX 1.6 compliance — ready for sbomify, OWASP CycloneDX Sunshine, CBOMkit, and GRC pipelines."
    }
  ];

  const PROBE_PROFILES = {
    none: {
      id: "none",
      label: "Classical Only",
      tone: "red",
      accent: "red",
      kicker: "SIMULATOR · POLICY: CLASSICAL ONLY",
      title: "Classical Only (Quantum-Vulnerable)",
      serverName: "legacy-web.example.com:443",
      serverConfig: ["TLS 1.2 / 1.3 · No ML-KEM", "Groups: X25519 : P-256 : P-384"],
      verdictId: "pv-none",
      p1: { active: true,  status: "fail", label: "✕ Handshake Failed", detail: "No shared PQC group", color: COLORS.red },
      p2: { active: false, status: "skip", label: "— Skipped", detail: "Early exit after Probe 1", color: COLORS.slate },
      p3: { active: false, status: "skip", label: "— Skipped", detail: "Not required", color: COLORS.slate },
      outColor: COLORS.red,
      outLabel: "Classical Only",
      paragraphs: [
        "<strong>Probe 1 (PQC-Only Offer)</strong> sends a TLS 1.3 ClientHello offering only Post-Quantum hybrid groups such as <code>X25519MLKEM768</code>.",
        "Because the server has no ML-KEM support configured, it rejects the PQC handshake. The engine then captures the actual negotiated classical group (e.g., <code>X25519</code> or <code>P-256</code> with its official OID) alongside TLS 1.0–1.3 checks and classifies the endpoint as <strong>Classical Only</strong>."
      ],
      calloutLabel: "SECURITY POSTURE · NIST QUANTUM LEVEL 0",
      callout: "nistQuantumSecurityLevel = 0 (Quantum-Vulnerable). Exposed to Harvest-Now, Decrypt-Later (HNDL) attacks — upgrade TLS stack or ADC to ML-KEM (Level 3+)."
    },
    client_preference: {
      id: "client_preference",
      label: "Client-driven PQC",
      tone: "orange",
      accent: "orange",
      kicker: "SIMULATOR · POLICY: CLIENT-DRIVEN PQC",
      title: "Client-driven PQC",
      serverName: "pqc-compat.example.com:443",
      serverConfig: ["TLS 1.3 · Client-driven PQC", "X25519MLKEM768 : X25519 : P-256"],
      verdictId: "pv-client",
      p1: { active: true,  status: "ok",   label: "✓ X25519MLKEM768", detail: "PQC handshake succeeded", color: COLORS.green },
      p2: { active: true,  status: "warn", label: "↳ Selected X25519", detail: "Followed client order", color: COLORS.orange },
      p3: { active: false, status: "skip", label: "— Skipped", detail: "Already confirmed client-driven", color: COLORS.slate },
      outColor: COLORS.orange,
      outLabel: "Client-driven PQC",
      paragraphs: [
        "<strong>Probe 1 succeeds</strong> — confirming the server supports ML-KEM hybrid key exchange when explicitly requested.",
        "Next, <strong>Probe 2</strong> offers classical groups (<code>X25519:P-256:P-384</code>) <em>before</em> PQC groups. Because the server honors client order and negotiates <code>X25519</code> instead of pushing PQC, it is classified as <strong>Client-driven PQC</strong>."
      ],
      calloutLabel: "OPERATIONAL INSIGHT",
      callout: "Modern PQC-first browsers get ML-KEM protection, but clients advertising classical groups first fall back to classical ECDHE."
    },
    server_preference: {
      id: "server_preference",
      label: "PQC first (legacy fallback)",
      tone: "yellow",
      accent: "yellow",
      kicker: "SIMULATOR · POLICY: PQC FIRST (LEGACY FALLBACK)",
      title: "PQC first (legacy fallback)",
      serverName: "pqc-first.example.com:443",
      serverConfig: ["TLS 1.3 · PQC First via HRR", "X25519MLKEM768 : P-256 : P-384"],
      verdictId: "pv-server",
      p1: { active: true, status: "ok",  label: "✓ X25519MLKEM768", detail: "PQC handshake succeeded", color: COLORS.green },
      p2: { active: true, status: "hrr", label: "↻ HRR → ML-KEM", detail: "Server forced PQC via HRR", color: COLORS.yellow },
      p3: { active: true, status: "ok",  label: "✓ X25519 Fallback", detail: "Legacy clients still served", color: COLORS.yellow },
      outColor: COLORS.yellow,
      outLabel: "PQC first (legacy fallback)",
      paragraphs: [
        "<strong>Probe 1 succeeds</strong> with ML-KEM. In <strong>Probe 2</strong> (classical listed first), the server overrides the client's classical key share by issuing a <strong>HelloRetryRequest (HRR)</strong> forcing <code>X25519MLKEM768</code>.",
        "Finally, <strong>Probe 3</strong> offers <em>only</em> classical groups to simulate a legacy client. The server gracefully allows fallback, earning the optimal migration classification: <strong>PQC first (legacy fallback)</strong>."
      ],
      calloutLabel: "RECOMMENDED MIGRATION TARGET · NIST LEVEL 3",
      callout: "Maximizes Post-Quantum protection (X25519MLKEM768 = nistQuantumSecurityLevel 3) via HRR without breaking legacy integrations."
    },
    pqc_only: {
      id: "pqc_only",
      label: "PQC only",
      tone: "green",
      accent: "green",
      kicker: "SIMULATOR · POLICY: PQC ONLY",
      title: "PQC only (Strict Enforcement)",
      serverName: "pqc-only.example.com:443",
      serverConfig: ["TLS 1.3 Only · Strict PQC", "X25519MLKEM768 : X25519KYBER768"],
      verdictId: "pv-only",
      p1: { active: true, status: "ok",   label: "✓ X25519MLKEM768", detail: "PQC handshake succeeded", color: COLORS.green },
      p2: { active: true, status: "hrr",  label: "↻ HRR → ML-KEM", detail: "Server forced PQC via HRR", color: COLORS.green },
      p3: { active: true, status: "fail", label: "✕ Classical Rejected", detail: "TLS alert · no fallback", color: COLORS.red },
      outColor: COLORS.green,
      outLabel: "PQC only",
      paragraphs: [
        "<strong>Probe 1 succeeds</strong> and <strong>Probe 2 triggers HelloRetryRequest (HRR)</strong> forcing ML-KEM — proving strong server-side PQC priority.",
        "In <strong>Probe 3 (Classical-Only Offer)</strong>, the server refuses the connection completely with a handshake alert. No classical downgrade is possible: <strong>PQC only</strong>."
      ],
      calloutLabel: "MAXIMUM QUANTUM ASSURANCE · NIST LEVEL 3 / 5",
      callout: "Zero classical key-exchange surface — strictly enforces ML-KEM (nistQuantumSecurityLevel 3 for ML-KEM-768, Level 5 for ML-KEM-1024)."
    }
  };

  const PROBE_ORDER = ["none", "client_preference", "server_preference", "pqc_only"];

  const DISCOVERY_STEPS = [
    {
      id: "auth",
      shortLabel: "1. Domain Scope",
      mode: "heyhack",
      kicker: "STEP 1 OF 4 · AUTHORIZED TARGET",
      title: "XC Recon Inside Generate CBOM",
      accent: "blue",
      nodes: ["d3-input"],
      flows: ["d3-f-in-hh"],
      paragraphs: [
        "Switch to the <strong>XC Recon</strong> tab inside <code>Generate CBOM</code>, enter an authorized root domain (for example, <code>example.go.th</code>), and optionally set custom <strong>Target Port(s)</strong> (default <code>443</code>, or multiple ports such as <code>443, 8443</code>).",
        "<strong>XC Recon (BYOK)</strong> is active today for external deep enumeration, while <strong>Built-in Fast Recon</strong> is planned as an upcoming zero-key option (<em>Soon</em>)."
      ],
      calloutLabel: "UNIFIED WORKFLOW",
      callout: "Direct FQDN/IP scanning and XC Recon subdomain discovery with custom ports live together inside Generate CBOM."
    },
    {
      id: "heyhack",
      shortLabel: "2. XC Recon (BYOK)",
      mode: "heyhack",
      kicker: "STEP 2 OF 4 · PER-USER ENCRYPTED BYOK",
      title: "XC Recon Deep EASM with Per-User Vault",
      accent: "purple",
      nodes: ["d3-input", "d3-vault", "d3-hh-api"],
      flows: ["d3-f-in-hh", "d3-f-hh1", "d3-f-hh-sel"],
      paragraphs: [
        "Analysts configure their personal <strong>XC Recon API Key</strong> in the BYOK panel. No shared default key is ever exposed to new accounts.",
        "Each key is encrypted at rest with <strong>AES-128-CBC + HMAC-SHA256</strong> with a 30-day automatic expiry, unlocking external EASM deep enumeration, instant import of prior scans, and scoped cleanup (local-only or remote deletion)."
      ],
      calloutLabel: "STRICT KEY ISOLATION",
      callout: "Every BYOK key is bound strictly to the authenticated user account and can be tested or revoked anytime."
    },
    {
      id: "native",
      shortLabel: "3. Built-in Recon (Soon)",
      mode: "native",
      kicker: "STEP 3 OF 4 · ROADMAP (COMING SOON)",
      title: "Built-in Fast Recon (Coming Soon)",
      accent: "green",
      nodes: ["d3-input", "d3-s1", "d3-s2", "d3-s3", "d3-s4", "d3-nat-out"],
      flows: ["d3-f-in-nat", "d3-f-n1", "d3-f-n2", "d3-f-n3", "d3-f-n4", "d3-f-nat-sel"],
      paragraphs: [
        "<strong>Built-in Fast Recon</strong> is currently marked <em>Soon</em> in the UI while XC Recon serves as the primary discovery engine.",
        "When enabled, it combines parallel CT Log &amp; OSINT lookups, wildcard-aware Smart DNS brute-forcing, port 443 liveness verification, and TLS certificate SAN mining with zero external API keys."
      ],
      calloutLabel: "FUTURE ROADMAP",
      callout: "Displayed grayed out with a 'Soon' badge in Generate CBOM -> XC Recon until released for production use."
    },
    {
      id: "handoff",
      shortLabel: "4. Batch CBOM Handoff",
      mode: "heyhack",
      kicker: "STEP 4 OF 4 · SCALE EXECUTION",
      title: "Select & Batch-Assess Discovered Endpoints",
      accent: "amber",
      nodes: ["d3-select", "d3-batch"],
      flows: ["d3-f-hh-sel", "d3-f-sel-batch"],
      paragraphs: [
        "Discovered subdomains and custom TLS ports from <strong>XC Recon</strong> appear directly in your discovery job table, ready for individual or bulk selection without losing your picks during live status updates.",
        "With one click, send selected endpoints straight into the <strong>parallel PQC &amp; CBOM assessment queue</strong> (6 concurrent workers, supporting up to <strong>5,000 targets</strong> per batch) and track live progress inside <code>Asset Inventory</code>."
      ],
      calloutLabel: "BUILT FOR LARGE ESTATES",
      callout: "Proven on real enterprise domains with hundreds of active subdomains and custom TLS ports in a single workflow."
    }
  ];

  const NIST_LEVEL_PROFILES = {
    lvl0: {
      id: "lvl0",
      level: 0,
      label: "Level 0 · Vulnerable",
      tone: "red",
      accent: "red",
      color: COLORS.red,
      kicker: "CYCLONEDX v1.6 · nistQuantumSecurityLevel: 0",
      title: "Level 0 — Quantum-Vulnerable",
      activeLayers: ["n4-kex", "n4-sig"],
      cardId: "n4-lvl0",
      cardY: 105,
      jsonTitle: "Key Exchange: X25519 (Classical)",
      jsonLines: [
        '"assetType": "algorithm",',
        '"oid": "1.3.101.110",',
        '"primitive": "key-agree",',
        '"parameterSetIdentifier": "256",',
        '"classicalSecurityLevel": 128,',
        '"nistQuantumSecurityLevel": 0'
      ],
      badgeTitle: "Level 0",
      badgeSub: "Vulnerable · Enc L1 / L5",
      badgeAction: "Priority: Upgrade KEX to ML-KEM",
      paragraphs: [
        "<strong>nistQuantumSecurityLevel = 0</strong> marks algorithms that provide <strong>zero post-quantum security</strong> because a fault-tolerant quantum computer running <strong>Shor's algorithm</strong> can break them in polynomial time.",
        "This includes all classical asymmetric cryptography — <code>X25519</code>, <code>P-256/P-384</code> (ECDHE), <code>RSA</code>, <code>ECDSA</code>, and legacy <code>3DES</code>. Even on PQC-ready TLS servers today, X.509 certificate signatures remain Level 0 until <strong>FIPS 204 (ML-DSA)</strong> certificates roll out."
      ],
      calloutLabel: "MIGRATION PRIORITY (HNDL RISK)",
      callout: "Any endpoint with Key Exchange at Level 0 is exposed to Harvest Now, Decrypt Later (HNDL) attacks. Prioritize enabling TLS 1.3 ML-KEM."
    },
    lvl1: {
      id: "lvl1",
      level: 1,
      label: "Level 1 · ML-KEM-512 / AES-128",
      tone: "blue",
      accent: "blue",
      color: COLORS.blue,
      kicker: "CYCLONEDX v1.6 · nistQuantumSecurityLevel: 1",
      title: "Level 1 — NIST Category 1 (≥ AES-128)",
      activeLayers: ["n4-kex", "n4-enc"],
      cardId: "n4-lvl1",
      cardY: 199,
      jsonTitle: "Encryption: AES-128-GCM / ML-KEM-512",
      jsonLines: [
        '"assetType": "algorithm",',
        '"oid": "2.16.840.1.101.3.4.1.6",',
        '"primitive": "ae",',
        '"parameterSetIdentifier": "128",',
        '"classicalSecurityLevel": 128,',
        '"nistQuantumSecurityLevel": 1'
      ],
      badgeTitle: "Level 1",
      badgeSub: "KEX L1 · ML-KEM-512 / AES-128",
      badgeAction: "Baseline Quantum-Safe",
      paragraphs: [
        "<strong>nistQuantumSecurityLevel = 1</strong> means breaking the algorithm requires quantum computing resources at least comparable to an exhaustive key search on <strong>AES-128</strong> (where Grover's algorithm reduces effective strength from 128 bits to ~64 quantum bits).",
        "In TLS, this applies to <strong>ML-KEM-512</strong> (FIPS 203 Category 1) and symmetric <strong>AES-128-GCM / AES-128-CBC</strong> ciphers. It provides baseline quantum safety, though NIST and NCSA recommend <strong>Level 3+</strong> for long-lived public TLS protection."
      ],
      calloutLabel: "WHY AES-128 IS LEVEL 1 (NOT LEVEL 0)",
      callout: "Symmetric ciphers resist Shor's algorithm; Grover's algorithm only halves key search complexity, keeping AES-128 at NIST Category 1."
    },
    lvl3: {
      id: "lvl3",
      level: 3,
      label: "Level 3 · ML-KEM-768",
      tone: "green",
      accent: "green",
      color: COLORS.green,
      kicker: "CYCLONEDX v1.6 · nistQuantumSecurityLevel: 3",
      title: "Level 3 — NIST Category 3 (Recommended)",
      activeLayers: ["n4-kex"],
      cardId: "n4-lvl3",
      cardY: 293,
      jsonTitle: "Key Exchange: X25519MLKEM768",
      jsonLines: [
        '"assetType": "algorithm",',
        '"oid": "2.16.840.1.101.3.4.4.2",',
        '"primitive": "kem",',
        '"parameterSetIdentifier": "768",',
        '"classicalSecurityLevel": 192,',
        '"nistQuantumSecurityLevel": 3'
      ],
      badgeTitle: "Level 3",
      badgeSub: "KEX L3 · Enc L5 (AES-256)",
      badgeAction: "Recommended Industry Default",
      paragraphs: [
        "<strong>nistQuantumSecurityLevel = 3</strong> corresponds to NIST PQC Category 3 — computational hardness at least equivalent to breaking <strong>AES-192</strong> on a quantum computer.",
        "This is the global production standard for PQC-ready TLS 1.3 today: <strong><code>X25519MLKEM768</code></strong> and <strong><code>SecP256r1MLKEM768</code></strong> (NIST FIPS 203 ML-KEM-768), supported by Chrome, Firefox, Edge, Cloudflare, Google, and F5 BIG-IP."
      ],
      calloutLabel: "INDUSTRY RECOMMENDED TARGET",
      callout: "ML-KEM-768 (Level 3) delivers strong post-quantum security with minimal TLS handshake latency — ideal for enterprise & government portals."
    },
    lvl5: {
      id: "lvl5",
      level: 5,
      label: "Level 5 · ML-KEM-1024 / AES-256",
      tone: "teal",
      accent: "teal",
      color: COLORS.teal,
      kicker: "CYCLONEDX v1.6 · nistQuantumSecurityLevel: 5",
      title: "Level 5 — NIST Category 5 (≥ AES-256)",
      activeLayers: ["n4-kex", "n4-enc"],
      cardId: "n4-lvl5",
      cardY: 387,
      jsonTitle: "Key Exchange: SecP384r1MLKEM1024",
      jsonLines: [
        '"assetType": "algorithm",',
        '"oid": "2.16.840.1.101.3.4.4.3",',
        '"primitive": "kem",',
        '"parameterSetIdentifier": "1024",',
        '"classicalSecurityLevel": 256,',
        '"nistQuantumSecurityLevel": 5'
      ],
      badgeTitle: "Level 5",
      badgeSub: "KEX L5 · Enc L5 (AES-256)",
      badgeAction: "Highest Post-Quantum Assurance",
      paragraphs: [
        "<strong>nistQuantumSecurityLevel = 5</strong> is the highest NIST PQC security category, matching the quantum search hardness of <strong>AES-256</strong> (~128 quantum bits of security even against Grover's algorithm).",
        "Applies to <strong>ML-KEM-1024</strong> (<code>SecP384r1MLKEM1024</code>), future <strong>ML-DSA-87</strong> signatures, and symmetric <strong>AES-256-GCM / ChaCha20-Poly1305</strong> ciphers — preferred for CNSA 2.0, defense, and ultra-long-lived sensitive data."
      ],
      calloutLabel: "MAXIMUM QUANTUM STRENGTH",
      callout: "Pair ML-KEM-1024 (KEX Level 5) with AES-256-GCM or ChaCha20-Poly1305 (Encryption Level 5) for maximum quantum resistance."
    }
  };

  const NIST_LEVEL_ORDER = ["lvl0", "lvl1", "lvl3", "lvl5"];

  /* ------------------------------------------------------------------------
     State
     ------------------------------------------------------------------------ */
  const state = {
    scenario: "workflow",       // "workflow" | "probing" | "discovery" | "nist"
    playing: true,
    narrativeCollapsed: false,
    legendOpen: true,
    presenting: false,

    // Scenario 1 state
    wfWalkthrough: false,
    wfStep: 0,                  // 0..4
    mockTarget: "www.example.go.th",
    mockTargetCustomized: false,
    mockRoot: "example.go.th",
    mockSource: "direct",       // "direct" | "recon"

    // Scenario 2 state
    probeWalkthrough: false,
    probeProfile: "server_preference", // default highlight: PQC first (legacy fallback)

    // Scenario 3 state
    discWalkthrough: false,
    discStep: 0,                // 0..3
    discMode: "heyhack",        // "heyhack" (default active) | "native" (soon) | "both"

    // Scenario 4 state (NIST Quantum Security Levels)
    nistWalkthrough: false,
    nistLevel: "lvl3"           // default highlight: Level 3 (ML-KEM-768)
  };

  function isIpLiteral(value) {
    const v = String(value || "").trim().replace(/^https?:\/\//i, "").split("/")[0].replace(/^\[|\]$/g, "");
    const host = v.indexOf(":") > -1 && v.indexOf("::") === -1 && (v.match(/:/g) || []).length === 1
      ? v.split(":")[0]
      : v;
    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(host)) return true;
    if (/^[0-9a-f:]+$/i.test(host) && host.indexOf(":") !== -1) return true;
    return false;
  }

  function cleanHostDisplay(value, fallback) {
    const raw = String(value || "").trim().replace(/^https?:\/\//i, "").split("/")[0];
    const clean = raw || fallback || "www.example.go.th";
    return clean.length > 22 ? clean.slice(0, 21) + "…" : clean;
  }

  function appendMockInput(parent, cfg) {
    const fo = svgEl("foreignObject", {
      x: cfg.x,
      y: cfg.y,
      width: cfg.w,
      height: cfg.h
    });

    const wrap = document.createElementNS("http://www.w3.org/1999/xhtml", "div");
    wrap.className = "fs-mock-wrap";

    const input = document.createElementNS("http://www.w3.org/1999/xhtml", "input");
    input.type = "text";
    input.className = "fs-mock-input";
    input.value = cfg.value || "";
    input.placeholder = cfg.placeholder || "domain or IP";
    input.setAttribute("aria-label", cfg.ariaLabel || "Mockup target input");
    input.setAttribute("autocomplete", "off");
    input.setAttribute("spellcheck", "false");

    const btn = document.createElementNS("http://www.w3.org/1999/xhtml", "button");
    btn.type = "button";
    btn.className = "fs-mock-btn" + (cfg.btnClass ? " " + cfg.btnClass : "");
    btn.textContent = cfg.btnText || "Scan";

    const stop = (ev) => ev.stopPropagation();
    wrap.addEventListener("click", stop);
    wrap.addEventListener("mousedown", stop);
    input.addEventListener("click", stop);
    input.addEventListener("mousedown", stop);

    input.addEventListener("input", (ev) => {
      if (typeof cfg.onLiveInput === "function") {
        cfg.onLiveInput(ev.target.value);
      }
    });

    input.addEventListener("keydown", (ev) => {
      ev.stopPropagation();
      if (ev.key === "Enter") {
        ev.preventDefault();
        if (typeof cfg.onSubmit === "function") {
          cfg.onSubmit(input.value);
        }
      }
    });

    btn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      if (typeof cfg.onSubmit === "function") {
        cfg.onSubmit(input.value);
      }
    });

    wrap.appendChild(input);
    wrap.appendChild(btn);
    fo.appendChild(wrap);
    parent.appendChild(fo);
    return { fo: fo, input: input, btn: btn };
  }

  /* ------------------------------------------------------------------------
     DOM Helpers
     ------------------------------------------------------------------------ */
  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach((k) => {
        if (k === "className") node.className = attrs[k];
        else if (k === "dataset") Object.assign(node.dataset, attrs[k]);
        else node.setAttribute(k, attrs[k]);
      });
    }
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function svgEl(tag, attrs, text) {
    const node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      Object.keys(attrs).forEach((k) => {
        node.setAttribute(k, String(attrs[k]));
      });
    }
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function addWrappedText(parent, x, y, lines, className, lineHeight) {
    const lh = lineHeight || 13.5;
    lines.forEach((line, idx) => {
      const t = svgEl("text", { x: x, y: y + idx * lh, class: className }, line);
      parent.appendChild(t);
    });
  }

  function drawZone(parent, cfg) {
    const g = svgEl("g", { class: "fs-zone" });
    const rect = svgEl("rect", {
      x: cfg.x, y: cfg.y, width: cfg.w, height: cfg.h,
      class: "fs-zone-rect",
      fill: cfg.fill,
      stroke: cfg.stroke,
      "stroke-dasharray": cfg.dashed ? "6 4" : "none"
    });
    g.appendChild(rect);

    const pillW = Math.min(cfg.w - 20, cfg.label.length * 6.8 + 18);
    const pill = svgEl("rect", {
      x: cfg.x + 12, y: cfg.y + 10, width: pillW, height: 21,
      rx: 6, ry: 6,
      fill: cfg.labelBg || cfg.stroke,
      opacity: cfg.labelBg ? "1" : "0.14"
    });
    g.appendChild(pill);

    const lbl = svgEl("text", {
      x: cfg.x + 21, y: cfg.y + 24,
      class: "fs-zone-label",
      fill: cfg.labelColor || cfg.stroke
    }, cfg.label);
    g.appendChild(lbl);

    parent.appendChild(g);
    return g;
  }

  function drawNodeCard(parent, cfg) {
    const g = svgEl("g", {
      class: "fs-node" + (cfg.highlighted ? " is-highlighted" : "") + (cfg.dimmed ? " is-dimmed" : ""),
      "data-node-id": cfg.id
    });

    const card = svgEl("rect", {
      x: cfg.x, y: cfg.y, width: cfg.w, height: cfg.h,
      class: "fs-node-card"
    });
    if (cfg.accentStroke) {
      card.setAttribute("stroke", cfg.accentStroke);
      if (cfg.highlighted) card.setAttribute("stroke-width", "2.4");
    }
    g.appendChild(card);

    // Top accent stripe or icon dot
    const stripe = svgEl("rect", {
      x: cfg.x + 1, y: cfg.y + 1, width: cfg.w - 2, height: 4,
      rx: 2, ry: 2,
      fill: cfg.accentStroke || COLORS.blue,
      opacity: cfg.dimmed ? "0.4" : "0.92"
    });
    g.appendChild(stripe);

    // Title
    const titleY = cfg.y + 24;
    const titleEl = svgEl("text", {
      x: cfg.x + 12, y: titleY,
      class: "fs-node-title"
    }, cfg.title);
    g.appendChild(titleEl);

    // Subtitle lines
    if (cfg.lines && cfg.lines.length) {
      addWrappedText(g, cfg.x + 12, titleY + 16, cfg.lines, "fs-node-sub", 13.5);
    }

    // Optional bottom status pill
    if (cfg.badge) {
      const bw = Math.min(cfg.w - 24, cfg.badge.length * 6.1 + 16);
      const bx = cfg.x + 12;
      const by = cfg.y + cfg.h - 24;
      const bg = svgEl("rect", {
        x: bx, y: by, width: bw, height: 17, rx: 8.5, ry: 8.5,
        fill: cfg.badgeColor || COLORS.blue,
        opacity: "0.14"
      });
      const txt = svgEl("text", {
        x: bx + 8, y: by + 11.8,
        class: "fs-pill-text",
        fill: cfg.badgeColor || COLORS.blue
      }, cfg.badge);
      g.appendChild(bg);
      g.appendChild(txt);
    }

    if (typeof cfg.onClick === "function") {
      g.addEventListener("click", cfg.onClick);
    }

    parent.appendChild(g);
    return g;
  }

  function drawFlowPath(layerPaths, layerLabels, cfg) {
    const path = svgEl("path", {
      d: cfg.d,
      class: "fs-flow-path" + (cfg.dashed ? " dashed" : "") + (cfg.active ? " is-active" : " is-dimmed"),
      stroke: cfg.color,
      "marker-end": "url(#arrow-" + (cfg.arrowKey || "blue") + ")",
      "data-flow-id": cfg.id,
      "data-active": cfg.active ? "true" : "false",
      "data-color": cfg.color,
      "data-speed": String(cfg.speed || 95),
      "data-packets": String(cfg.packets || 2)
    });
    layerPaths.appendChild(path);

    if (cfg.label && cfg.labelPos) {
      const lw = cfg.label.length * 5.8 + 12;
      const lx = cfg.labelPos[0] - lw / 2;
      const ly = cfg.labelPos[1] - 10;
      const g = svgEl("g", { opacity: cfg.active ? "1" : "0.28" });
      g.appendChild(svgEl("rect", {
        x: lx, y: ly, width: lw, height: 18,
        class: "fs-flow-label-bg",
        stroke: cfg.active ? cfg.color : "rgba(100,116,139,0.25)"
      }));
      g.appendChild(svgEl("text", {
        x: cfg.labelPos[0], y: ly + 12.2,
        "text-anchor": "middle",
        class: "fs-flow-label"
      }, cfg.label));
      layerLabels.appendChild(g);
    }
    return path;
  }

  function buildArrowDefs(svg) {
    const defs = svgEl("defs");
    Object.keys(COLORS).forEach((key) => {
      const m = svgEl("marker", {
        id: "arrow-" + key,
        viewBox: "0 0 10 10",
        refX: "8.2",
        refY: "5",
        markerWidth: "6",
        markerHeight: "6",
        orient: "auto-start-reverse"
      });
      m.appendChild(svgEl("path", {
        d: "M 0 1.5 L 9 5 L 0 8.5 z",
        fill: COLORS[key]
      }));
      defs.appendChild(m);
    });
    svg.appendChild(defs);
  }

  /* ------------------------------------------------------------------------
     SVG Renderer 1: End-to-End Workflow
     ------------------------------------------------------------------------ */
  function renderWorkflowSvg(svg) {
    svg.innerHTML = "";
    svg.setAttribute("viewBox", "0 0 950 470");
    buildArrowDefs(svg);

    const activeStep = state.wfWalkthrough ? WORKFLOW_STEPS[state.wfStep] : null;
    const isNodeOn = (id) => !activeStep || activeStep.nodes.indexOf(id) !== -1;
    const isFlowOn = (id) => !activeStep || activeStep.flows.indexOf(id) !== -1;
    const isDark = document.documentElement.getAttribute("data-theme") !== "light";

    const layerZones = svgEl("g");
    const layerPaths = svgEl("g");
    const layerNodes = svgEl("g");
    const layerLabels = svgEl("g");
    const layerPackets = svgEl("g", { class: "fs-packet-layer" });
    svg.appendChild(layerZones);
    svg.appendChild(layerPaths);
    svg.appendChild(layerNodes);
    svg.appendChild(layerLabels);
    svg.appendChild(layerPackets);

    // Zones (shifted +26px right of Zone 1 to give mockup inputs comfortable width)
    drawZone(layerZones, {
      x: 16, y: 20, w: 212, h: 430,
      label: "1. Input & Discovery",
      fill: isDark ? "rgba(217,119,6,0.08)" : "rgba(255,247,237,0.75)",
      stroke: "#D97706"
    });
    drawZone(layerZones, {
      x: 254, y: 20, w: 254, h: 430,
      label: "2. PQC CBOM Platform",
      fill: isDark ? "rgba(0,113,227,0.09)" : "rgba(239,246,255,0.75)",
      stroke: "#0071E3"
    });
    drawZone(layerZones, {
      x: 534, y: 20, w: 188, h: 214,
      label: "3. Target Endpoints",
      fill: isDark ? "rgba(100,116,139,0.1)" : "rgba(248,250,252,0.85)",
      stroke: "#64748B",
      dashed: true
    });
    drawZone(layerZones, {
      x: 742, y: 20, w: 192, h: 214,
      label: "4. Policy Verdict",
      fill: isDark ? "rgba(124,58,237,0.09)" : "rgba(245,243,255,0.72)",
      stroke: "#7C3AED"
    });
    drawZone(layerZones, {
      x: 534, y: 256, w: 400, h: 194,
      label: "5. Audit-Ready Deliverables",
      fill: isDark ? "rgba(22,163,74,0.08)" : "rgba(240,253,244,0.75)",
      stroke: "#16A34A"
    });

    const directIsIp = isIpLiteral(state.mockTarget);
    const activeTargetDisplay = state.mockSource === "recon"
      ? "*." + cleanHostDisplay(state.mockRoot, "example.go.th")
      : cleanHostDisplay(state.mockTarget, "www.example.go.th");

    // Node 1A: Direct FQDN / IP with live interactive mockup input
    const directCard = drawNodeCard(layerNodes, {
      id: "wf-direct", x: 28, y: 62, w: 188, h: 148,
      title: "Direct FQDN / IP",
      lines: ["Domain or IP + custom ports"],
      badge: directIsIp ? "IP · -noservername" : "FQDN · Custom Port(s)",
      badgeColor: directIsIp ? COLORS.teal : COLORS.amber,
      accentStroke: COLORS.amber,
      highlighted: activeStep && isNodeOn("wf-direct"),
      dimmed: !isNodeOn("wf-direct"),
      onClick: () => jumpWorkflowStep(0)
    });

    const directHintEl = svgEl("text", {
      x: 40, y: 164, class: "fs-node-sub"
    }, directIsIp ? "RFC 6066 IP literal probe" : "Single or batch (max 5,000)");
    directCard.appendChild(directHintEl);

    // Grab badge elements inside directCard for live in-place updates
    const directBadgeText = directCard.querySelector(".fs-pill-text");
    const directBadgeRects = directCard.querySelectorAll("rect");
    const directBadgeBg = directBadgeRects[directBadgeRects.length - 1];

    // Node 1B: XC Recon Discovery with live interactive root-domain mockup input
    const reconCard = drawNodeCard(layerNodes, {
      id: "wf-recon", x: 28, y: 238, w: 188, h: 152,
      title: "XC Recon",
      lines: ["Per-User BYOK Discovery"],
      badge: "Custom Ports · BYOK",
      badgeColor: COLORS.teal,
      accentStroke: COLORS.teal,
      highlighted: activeStep && isNodeOn("wf-recon"),
      dimmed: !isNodeOn("wf-recon"),
      onClick: () => jumpWorkflowStep(0)
    });

    const reconHintEl = svgEl("text", {
      x: 40, y: 344, class: "fs-node-sub"
    }, "Built-in Recon: Coming Soon");
    reconCard.appendChild(reconHintEl);

    drawNodeCard(layerNodes, {
      id: "wf-queue", x: 272, y: 66, w: 218, h: 86,
      title: "Parallel Scan Queue",
      lines: ["6 concurrent TLS workers", "Batch up to 5,000 endpoints"],
      badge: "Async Background Queue",
      badgeColor: COLORS.blue,
      accentStroke: COLORS.blue,
      highlighted: activeStep && isNodeOn("wf-queue"),
      dimmed: !isNodeOn("wf-queue"),
      onClick: () => jumpWorkflowStep(1)
    });

    drawNodeCard(layerNodes, {
      id: "wf-engine", x: 272, y: 184, w: 218, h: 106,
      title: "OpenSSL 3.5.7 + oqsprovider",
      lines: ["ML-KEM hybrid key shares", "TLS 1.0–1.3 + 3-level policy", "Cert, pubkey & cipher audit"],
      badge: "ML-KEM · TLS 1.0–1.3",
      badgeColor: COLORS.green,
      accentStroke: COLORS.green,
      highlighted: activeStep && isNodeOn("wf-engine"),
      dimmed: !isNodeOn("wf-engine"),
      onClick: () => jumpWorkflowStep(1)
    });

    drawNodeCard(layerNodes, {
      id: "wf-inventory", x: 272, y: 326, w: 218, h: 98,
      title: "Asset Inventory",
      lines: ["Grouped by Root Domain", "TLS 1.0–1.3 & NIST Level (0–5)", "Hierarchical policy filter"],
      badge: "Multi-Domain View",
      badgeColor: COLORS.blue,
      accentStroke: COLORS.blue,
      highlighted: activeStep && isNodeOn("wf-inventory"),
      dimmed: !isNodeOn("wf-inventory"),
      onClick: () => jumpWorkflowStep(3)
    });

    const targetCard = drawNodeCard(layerNodes, {
      id: "wf-target", x: 548, y: 74, w: 160, h: 128,
      title: "TLS Endpoints",
      lines: [
        activeTargetDisplay,
        state.mockSource === "recon" ? "Discovered TLS hosts" : (directIsIp ? "IP · -noservername" : "FQDN · SNI / Port"),
        "Public Web / BIG-IP VIP"
      ],
      badge: "Active TLS Ports",
      badgeColor: COLORS.slate,
      accentStroke: COLORS.slate,
      highlighted: activeStep && isNodeOn("wf-target"),
      dimmed: !isNodeOn("wf-target"),
      onClick: () => jumpWorkflowStep(2)
    });

    const targetSubTexts = targetCard.querySelectorAll(".fs-node-sub");
    const targetHostEl = targetSubTexts[0];
    const targetModeEl = targetSubTexts[1];
    if (targetHostEl) {
      targetHostEl.setAttribute("font-weight", "700");
      targetHostEl.setAttribute("fill", COLORS.blue);
    }

    // Wire live mockup inputs AFTER target elements exist so live typing updates them in-place!
    appendMockInput(directCard, {
      x: 40, y: 116, w: 164, h: 30,
      value: state.mockTarget,
      placeholder: "domain or IP...",
      ariaLabel: "Mockup domain or IP address",
      btnText: "Scan",
      onLiveInput: (val) => {
        state.mockTarget = val;
        state.mockTargetCustomized = Boolean(String(val || "").trim());
        state.mockSource = "direct";
        const isIp = isIpLiteral(val);
        const display = cleanHostDisplay(val, "www.example.go.th");
        if (directHintEl) directHintEl.textContent = isIp ? "RFC 6066 IP literal probe" : "Single or batch (max 5,000)";
        if (directBadgeText) {
          directBadgeText.textContent = isIp ? "IP · -noservername" : "FQDN · Custom Port(s)";
          directBadgeText.setAttribute("fill", isIp ? COLORS.teal : COLORS.amber);
        }
        if (directBadgeBg) {
          directBadgeBg.setAttribute("fill", isIp ? COLORS.teal : COLORS.amber);
        }
        if (targetHostEl) targetHostEl.textContent = display;
        if (targetModeEl) targetModeEl.textContent = isIp ? "IP · -noservername" : "FQDN · SNI / Port";
      },
      onSubmit: (val) => {
        state.mockTarget = String(val || "").trim() || "www.example.go.th";
        state.mockTargetCustomized = true;
        state.mockSource = "direct";
        state.playing = true;
        state.wfWalkthrough = false;
        renderAll();
      }
    });

    appendMockInput(reconCard, {
      x: 40, y: 294, w: 164, h: 30,
      value: state.mockRoot,
      placeholder: "example.go.th",
      ariaLabel: "Mockup root domain for discovery",
      btnText: "Find",
      btnClass: "teal",
      onLiveInput: (val) => {
        state.mockRoot = val;
        state.mockSource = "recon";
        const display = "*." + cleanHostDisplay(val, "example.go.th");
        if (targetHostEl) targetHostEl.textContent = display;
        if (targetModeEl) targetModeEl.textContent = "Discovered TLS hosts";
      },
      onSubmit: (val) => {
        state.mockRoot = String(val || "").trim() || "example.go.th";
        state.mockSource = "recon";
        state.playing = true;
        state.wfWalkthrough = false;
        renderAll();
      }
    });

    // Policy Verdict composite card (4 policy pills inside)
    const policyOn = isNodeOn("wf-policy");
    const pg = svgEl("g", {
      class: "fs-node" + (activeStep && policyOn ? " is-highlighted" : "") + (!policyOn ? " is-dimmed" : ""),
      "data-node-id": "wf-policy"
    });
    pg.appendChild(svgEl("rect", {
      x: 754, y: 66, width: 168, height: 148,
      class: "fs-node-card",
      stroke: COLORS.purple
    }));
    pg.appendChild(svgEl("rect", {
      x: 755, y: 67, width: 166, height: 4, rx: 2, fill: COLORS.purple
    }));
    pg.appendChild(svgEl("text", { x: 766, y: 88, class: "fs-node-title" }, "4 Policy Levels"));
    const levels = [
      { label: "● PQC only", color: COLORS.green },
      { label: "● PQC first (fallback)", color: COLORS.yellow },
      { label: "● Client-driven PQC", color: COLORS.orange },
      { label: "● Classical Only", color: COLORS.red }
    ];
    levels.forEach((lv, i) => {
      const py = 100 + i * 27;
      pg.appendChild(svgEl("rect", {
        x: 764, y: py, width: 148, height: 21, rx: 6,
        fill: lv.color, opacity: "0.12"
      }));
      pg.appendChild(svgEl("text", {
        x: 772, y: py + 14,
        class: "fs-pill-text",
        fill: lv.color
      }, lv.label));
    });
    pg.addEventListener("click", () => jumpWorkflowStep(2));
    layerNodes.appendChild(pg);

    drawNodeCard(layerNodes, {
      id: "wf-cbom", x: 550, y: 310, w: 176, h: 118,
      title: "CycloneDX 1.6 CBOM",
      lines: ["4 asset types + OIDs", "nistQuantumSecurityLevel", "Protocol · Alg · Cert · Key", "sbomify & CBOMkit ready"],
      badge: "Level-2 CBOM JSON",
      badgeColor: COLORS.green,
      accentStroke: COLORS.green,
      highlighted: activeStep && isNodeOn("wf-cbom"),
      dimmed: !isNodeOn("wf-cbom"),
      onClick: () => jumpWorkflowStep(4)
    });

    drawNodeCard(layerNodes, {
      id: "wf-pdf", x: 742, y: 310, w: 176, h: 118,
      title: "Assessment Report",
      lines: ["English A4 PDF report", "PQC & TLS 1.0/1.1 audit", "Domain, host or selection", "Executive & audit ready"],
      badge: "Download Report",
      badgeColor: COLORS.purple,
      accentStroke: COLORS.purple,
      highlighted: activeStep && isNodeOn("wf-pdf"),
      dimmed: !isNodeOn("wf-pdf"),
      onClick: () => jumpWorkflowStep(4)
    });

    // Flow Paths
    drawFlowPath(layerPaths, layerLabels, {
      id: "wf-f1", d: "M 216 112 L 268 112",
      color: COLORS.amber, arrowKey: "amber", active: isFlowOn("wf-f1"),
      speed: 85, packets: 1
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "wf-f2", d: "M 216 306 C 244 306, 240 130, 268 130",
      color: COLORS.teal, arrowKey: "teal", active: isFlowOn("wf-f2"),
      speed: 95, packets: 2
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "wf-f3", d: "M 381 152 L 381 180",
      color: COLORS.blue, arrowKey: "blue", active: isFlowOn("wf-f3"),
      speed: 75, packets: 1
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "wf-f4", d: "M 490 218 C 518 218, 518 122, 544 122",
      color: COLORS.green, arrowKey: "green", active: isFlowOn("wf-f4"),
      speed: 105, packets: 2,
      label: "ML-KEM Probes", labelPos: [518, 110]
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "wf-f5", d: "M 548 162 C 518 162, 518 252, 494 252",
      color: COLORS.amber, arrowKey: "amber", dashed: true, active: isFlowOn("wf-f5"),
      speed: 95, packets: 2,
      label: "HRR / Certs", labelPos: [518, 244]
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "wf-f6", d: "M 708 138 L 750 138",
      color: COLORS.purple, arrowKey: "purple", active: isFlowOn("wf-f6"),
      speed: 80, packets: 1
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "wf-f7", d: "M 381 290 L 381 322",
      color: COLORS.blue, arrowKey: "blue", active: isFlowOn("wf-f7"),
      speed: 75, packets: 1
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "wf-f8", d: "M 490 366 L 546 366",
      color: COLORS.green, arrowKey: "green", active: isFlowOn("wf-f8"),
      speed: 90, packets: 2
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "wf-f9", d: "M 490 394 C 566 394, 616 444, 830 444 L 830 432",
      color: COLORS.purple, arrowKey: "purple", active: isFlowOn("wf-f9"),
      speed: 120, packets: 2
    });
  }

  /* ------------------------------------------------------------------------
     SVG Renderer 2: 3-Level PQC Policy Probing (Live Target Simulator)
     ------------------------------------------------------------------------ */
  function renderProbingSvg(svg) {
    svg.innerHTML = "";
    svg.setAttribute("viewBox", "0 0 920 470");
    buildArrowDefs(svg);

    const prof = PROBE_PROFILES[state.probeProfile];
    const isDark = document.documentElement.getAttribute("data-theme") !== "light";

    const layerZones = svgEl("g");
    const layerPaths = svgEl("g");
    const layerNodes = svgEl("g");
    const layerLabels = svgEl("g");
    const layerPackets = svgEl("g", { class: "fs-packet-layer" });
    svg.appendChild(layerZones);
    svg.appendChild(layerPaths);
    svg.appendChild(layerNodes);
    svg.appendChild(layerLabels);
    svg.appendChild(layerPackets);

    // Zones
    drawZone(layerZones, {
      x: 16, y: 20, w: 224, h: 430,
      label: "OpenSSL 3.5.7 Probe Engine",
      fill: isDark ? "rgba(0,113,227,0.09)" : "rgba(239,246,255,0.75)",
      stroke: "#0071E3"
    });

    const targetStroke = COLORS[prof.tone] || COLORS.blue;
    const targetFillLight = {
      red: "rgba(254,242,242,0.85)",
      orange: "rgba(255,247,237,0.85)",
      yellow: "rgba(254,252,232,0.88)",
      amber: "rgba(255,251,235,0.85)",
      blue: "rgba(239,246,255,0.85)",
      green: "rgba(240,253,244,0.85)"
    }[prof.tone];
    const targetFillDark = {
      red: "rgba(228,0,43,0.1)",
      orange: "rgba(234,88,12,0.11)",
      yellow: "rgba(202,138,4,0.12)",
      amber: "rgba(217,119,6,0.1)",
      blue: "rgba(0,113,227,0.11)",
      green: "rgba(22,163,74,0.1)"
    }[prof.tone];

    drawZone(layerZones, {
      x: 324, y: 46, w: 264, h: 378,
      label: "Simulated Target Server (:443)",
      fill: isDark ? targetFillDark : targetFillLight,
      stroke: targetStroke,
      dashed: true
    });

    drawZone(layerZones, {
      x: 668, y: 20, w: 236, h: 430,
      label: "Classified Policy Verdict",
      fill: isDark ? "rgba(100,116,139,0.09)" : "rgba(248,250,252,0.85)",
      stroke: "#64748B"
    });

    // Left: 3 Probes
    drawNodeCard(layerNodes, {
      id: "p2-p1", x: 30, y: 68, w: 196, h: 106,
      title: "Probe 1 · PQC-Only Offer",
      lines: ["ClientHello offers ONLY", "ML-KEM hybrid groups", "(X25519MLKEM768, etc.)"],
      badge: prof.p1.label,
      badgeColor: prof.p1.color,
      accentStroke: prof.p1.color,
      highlighted: prof.p1.active,
      dimmed: !prof.p1.active
    });

    drawNodeCard(layerNodes, {
      id: "p2-p2", x: 30, y: 194, w: 196, h: 106,
      title: "Probe 2 · Classical First",
      lines: ["Offers X25519:P-256:P-384", "BEFORE PQC groups to", "test Server HRR priority"],
      badge: prof.p2.label,
      badgeColor: prof.p2.color,
      accentStroke: prof.p2.active ? prof.p2.color : COLORS.slate,
      highlighted: prof.p2.active,
      dimmed: !prof.p2.active
    });

    drawNodeCard(layerNodes, {
      id: "p2-p3", x: 30, y: 320, w: 196, h: 106,
      title: "Probe 3 · Classical-Only",
      lines: ["Simulates legacy browser", "with zero PQC groups to", "test strict enforcement"],
      badge: prof.p3.label,
      badgeColor: prof.p3.color,
      accentStroke: prof.p3.active ? prof.p3.color : COLORS.slate,
      highlighted: prof.p3.active,
      dimmed: !prof.p3.active
    });

    // Center: Target TLS Server Detail Card
    const tg = svgEl("g", { class: "fs-node is-highlighted", "data-node-id": "p2-target" });
    tg.appendChild(svgEl("rect", {
      x: 340, y: 86, width: 232, height: 322,
      class: "fs-node-card",
      stroke: targetStroke,
      "stroke-width": "2.2"
    }));
    tg.appendChild(svgEl("rect", {
      x: 341, y: 87, width: 230, height: 5, rx: 2, fill: targetStroke
    }));
    const displayedServerName = state.mockTargetCustomized
      ? cleanHostDisplay(state.mockTarget, prof.serverName) + ":443"
      : prof.serverName;
    tg.appendChild(svgEl("text", { x: 356, y: 112, class: "fs-node-title" }, displayedServerName));
    addWrappedText(tg, 356, 129, prof.serverConfig, "fs-node-sub", 13.5);

    // Inside target card: 3 probe reaction rows
    const reactions = [
      { title: "On Probe 1 (PQC-Only):", data: prof.p1, y: 162 },
      { title: "On Probe 2 (Classical First):", data: prof.p2, y: 234 },
      { title: "On Probe 3 (Classical-Only):", data: prof.p3, y: 306 }
    ];
    reactions.forEach((r) => {
      const box = svgEl("rect", {
        x: 354, y: r.y, width: 204, height: 58, rx: 9,
        fill: r.data.active ? r.data.color : COLORS.slate,
        opacity: r.data.active ? "0.11" : "0.06",
        stroke: r.data.active ? r.data.color : "rgba(100,116,139,0.22)",
        "stroke-width": r.data.active ? "1.3" : "1"
      });
      tg.appendChild(box);
      tg.appendChild(svgEl("text", {
        x: 364, y: r.y + 18,
        class: "fs-node-sub",
        "font-weight": "600"
      }, r.title));
      tg.appendChild(svgEl("text", {
        x: 364, y: r.y + 35,
        class: "fs-pill-text",
        fill: r.data.active ? r.data.color : COLORS.slate,
        "font-size": "11"
      }, r.data.label));
      tg.appendChild(svgEl("text", {
        x: 364, y: r.y + 49,
        class: "fs-node-sub",
        "font-size": "9.8"
      }, r.data.detail));
    });
    layerNodes.appendChild(tg);

    // Right: 4 Clickable Policy Verdict Cards
    const verdicts = [
      { id: "pv-none",   key: "none",              y: 66,  title: "Classical Only",              sub: "No PQC · Legacy TLS only",       color: COLORS.red },
      { id: "pv-client", key: "client_preference", y: 162, title: "Client-driven PQC",           sub: "Follows client group order",     color: COLORS.orange },
      { id: "pv-server", key: "server_preference", y: 258, title: "PQC first (legacy fallback)", sub: "Server HRR · Legacy fallback OK", color: COLORS.yellow },
      { id: "pv-only",   key: "pqc_only",          y: 354, title: "PQC only",                    sub: "Strict ML-KEM · Rejects legacy", color: COLORS.green }
    ];

    let activeVerdictY = 298;
    verdicts.forEach((v) => {
      const winner = v.key === prof.id;
      if (winner) activeVerdictY = v.y + 40;
      drawNodeCard(layerNodes, {
        id: v.id, x: 682, y: v.y, w: 208, h: 80,
        title: (winner ? "✓ " : "") + v.title,
        lines: [v.sub],
        badge: winner ? "ACTIVE VERDICT" : "Click to simulate",
        badgeColor: winner ? v.color : COLORS.slate,
        accentStroke: v.color,
        highlighted: winner,
        dimmed: !winner,
        onClick: () => selectProbeProfile(v.key, false)
      });
    });

    // Animated Paths: Probes -> Target
    const colorKeyFor = (hex) => {
      return Object.keys(COLORS).find((k) => COLORS[k] === hex) || "blue";
    };

    drawFlowPath(layerPaths, layerLabels, {
      id: "p2-f1", d: "M 226 120 C 282 120, 286 190, 336 190",
      color: prof.p1.color, arrowKey: colorKeyFor(prof.p1.color),
      active: prof.p1.active, speed: 95, packets: 2,
      label: "Probe 1", labelPos: [280, 146]
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "p2-f2", d: "M 226 247 C 282 247, 286 262, 336 262",
      color: prof.p2.active ? prof.p2.color : COLORS.slate,
      arrowKey: colorKeyFor(prof.p2.active ? prof.p2.color : COLORS.slate),
      dashed: prof.p2.status === "hrr",
      active: prof.p2.active, speed: 95, packets: 2,
      label: prof.p2.status === "hrr" ? "Probe 2 · HRR" : "Probe 2",
      labelPos: [280, 250]
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "p2-f3", d: "M 226 372 C 282 372, 286 334, 336 334",
      color: prof.p3.active ? prof.p3.color : COLORS.slate,
      arrowKey: colorKeyFor(prof.p3.active ? prof.p3.color : COLORS.slate),
      active: prof.p3.active, speed: 95, packets: 2,
      label: "Probe 3", labelPos: [280, 358]
    });

    // Animated Path: Target -> Winning Verdict
    drawFlowPath(layerPaths, layerLabels, {
      id: "p2-fout", d: "M 572 248 C 626 248, 626 " + activeVerdictY + ", 678 " + activeVerdictY,
      color: prof.outColor, arrowKey: colorKeyFor(prof.outColor),
      active: true, speed: 110, packets: 3,
      label: prof.outLabel, labelPos: [626, Math.round((248 + activeVerdictY) / 2) - 14]
    });
  }

  /* ------------------------------------------------------------------------
     SVG Renderer 3: XC Recon Discovery (XC Recon BYOK vs Built-in Soon)
     ------------------------------------------------------------------------ */
  function renderDiscoverySvg(svg) {
    svg.innerHTML = "";
    svg.setAttribute("viewBox", "0 0 920 470");
    buildArrowDefs(svg);

    const activeStep = state.discWalkthrough ? DISCOVERY_STEPS[state.discStep] : null;
    const mode = activeStep ? activeStep.mode : state.discMode;
    const isDark = document.documentElement.getAttribute("data-theme") !== "light";

    const isNodeOn = (id) => {
      if (activeStep) return activeStep.nodes.indexOf(id) !== -1;
      if (mode === "both") return true;
      if (id === "d3-input" || id === "d3-select" || id === "d3-batch") return true;
      if (mode === "native") return id.indexOf("d3-s") === 0 || id === "d3-nat-out";
      if (mode === "heyhack") return id === "d3-vault" || id === "d3-hh-api";
      return true;
    };

    const isFlowOn = (id) => {
      if (activeStep) return activeStep.flows.indexOf(id) !== -1;
      if (mode === "both") return true;
      if (id === "d3-f-sel-batch") return true;
      if (mode === "native") return id === "d3-f-in-nat" || id.indexOf("d3-f-n") === 0 || id === "d3-f-nat-sel";
      if (mode === "heyhack") return id === "d3-f-in-hh" || id === "d3-f-hh1" || id === "d3-f-hh-sel";
      return true;
    };

    const layerZones = svgEl("g");
    const layerPaths = svgEl("g");
    const layerNodes = svgEl("g");
    const layerLabels = svgEl("g");
    const layerPackets = svgEl("g", { class: "fs-packet-layer" });
    svg.appendChild(layerZones);
    svg.appendChild(layerPaths);
    svg.appendChild(layerNodes);
    svg.appendChild(layerLabels);
    svg.appendChild(layerPackets);

    // Zones
    drawZone(layerZones, {
      x: 16, y: 120, w: 168, h: 226,
      label: "Root Domain",
      fill: isDark ? "rgba(0,113,227,0.09)" : "rgba(239,246,255,0.75)",
      stroke: "#0071E3"
    });
    drawZone(layerZones, {
      x: 208, y: 20, w: 488, h: 228,
      label: "Built-in Fast Recon (Coming Soon)",
      fill: isDark ? "rgba(100,116,139,0.08)" : "rgba(248,250,252,0.82)",
      stroke: "#64748B",
      dashed: true
    });
    drawZone(layerZones, {
      x: 208, y: 268, w: 488, h: 182,
      label: "XC Recon External EASM (Active · Per-User BYOK)",
      fill: isDark ? "rgba(124,58,237,0.09)" : "rgba(245,243,255,0.76)",
      stroke: "#7C3AED"
    });
    drawZone(layerZones, {
      x: 720, y: 92, w: 184, h: 286,
      label: "Batch CBOM Handoff",
      fill: isDark ? "rgba(217,119,6,0.09)" : "rgba(255,247,237,0.78)",
      stroke: "#D97706"
    });

    // Left Input with live mockup root-domain input
    const d3InputCard = drawNodeCard(layerNodes, {
      id: "d3-input", x: 24, y: 164, w: 152, h: 158,
      title: "Authorized Root",
      lines: ["Enter root domain:"],
      badge: "Custom Port(s)",
      badgeColor: COLORS.blue,
      accentStroke: COLORS.blue,
      highlighted: isNodeOn("d3-input"),
      dimmed: !isNodeOn("d3-input"),
      onClick: () => jumpDiscoveryStep(0)
    });
    d3InputCard.appendChild(svgEl("text", { x: 36, y: 266, class: "fs-node-sub" }, "Ports: 443, 8443, etc."));
    d3InputCard.appendChild(svgEl("text", { x: 36, y: 280, class: "fs-node-sub" }, "Scoped authorization"));
    appendMockInput(d3InputCard, {
      x: 34, y: 214, w: 132, h: 28,
      value: state.mockRoot,
      placeholder: "example.go.th",
      ariaLabel: "Mockup root domain",
      btnText: "Go",
      btnClass: "blue",
      onLiveInput: (val) => {
        state.mockRoot = val;
      },
      onSubmit: (val) => {
        state.mockRoot = String(val || "").trim() || "example.go.th";
        state.playing = true;
        renderAll();
      }
    });

    // Native 4-Stage Pipeline
    drawNodeCard(layerNodes, {
      id: "d3-s1", x: 224, y: 64, w: 144, h: 78,
      title: "1. CT Logs & OSINT",
      lines: ["crt.sh · CertSpotter", "HackerTarget · RapidDNS"],
      badge: "4 Parallel Sources",
      badgeColor: COLORS.green,
      accentStroke: COLORS.green,
      highlighted: isNodeOn("d3-s1"),
      dimmed: !isNodeOn("d3-s1"),
      onClick: () => jumpDiscoveryStep(2)
    });

    drawNodeCard(layerNodes, {
      id: "d3-s2", x: 384, y: 64, w: 144, h: 78,
      title: "2. Smart DNS Brute",
      lines: ["Wildcard DNS check", "190+ corp/gov wordlist"],
      badge: "Zero Noise",
      badgeColor: COLORS.green,
      accentStroke: COLORS.green,
      highlighted: isNodeOn("d3-s2"),
      dimmed: !isNodeOn("d3-s2"),
      onClick: () => jumpDiscoveryStep(2)
    });

    drawNodeCard(layerNodes, {
      id: "d3-s3", x: 224, y: 156, w: 144, h: 78,
      title: "3. Port 443 Probe",
      lines: ["Concurrent TCP/TLS", "liveness verification"],
      badge: "Live HTTPS Only",
      badgeColor: COLORS.teal,
      accentStroke: COLORS.teal,
      highlighted: isNodeOn("d3-s3"),
      dimmed: !isNodeOn("d3-s3"),
      onClick: () => jumpDiscoveryStep(2)
    });

    drawNodeCard(layerNodes, {
      id: "d3-s4", x: 384, y: 156, w: 144, h: 78,
      title: "4. TLS SAN Mining",
      lines: ["Extracts extra FQDNs", "from cert SAN fields"],
      badge: "Auto-Expansion",
      badgeColor: COLORS.teal,
      accentStroke: COLORS.teal,
      highlighted: isNodeOn("d3-s4"),
      dimmed: !isNodeOn("d3-s4"),
      onClick: () => jumpDiscoveryStep(2)
    });

    drawNodeCard(layerNodes, {
      id: "d3-nat-out", x: 544, y: 92, w: 138, h: 118,
      title: "Local Results",
      lines: ["Finishes in ~15–25s", "No API key needed", "Stored in local DB"],
      badge: "Zero External Keys",
      badgeColor: COLORS.green,
      accentStroke: COLORS.green,
      highlighted: isNodeOn("d3-nat-out"),
      dimmed: !isNodeOn("d3-nat-out"),
      onClick: () => jumpDiscoveryStep(2)
    });

    // XC Recon BYOK Pipeline
    drawNodeCard(layerNodes, {
      id: "d3-vault", x: 226, y: 314, w: 204, h: 116,
      title: "Per-User BYOK Vault",
      lines: ["AES-128-CBC + HMAC-SHA256", "30-day automatic key expiry", "Isolated per user account"],
      badge: "Encrypted Vault",
      badgeColor: COLORS.purple,
      accentStroke: COLORS.purple,
      highlighted: isNodeOn("d3-vault"),
      dimmed: !isNodeOn("d3-vault"),
      onClick: () => jumpDiscoveryStep(1)
    });

    drawNodeCard(layerNodes, {
      id: "d3-hh-api", x: 462, y: 314, w: 218, h: 116,
      title: "XC Recon Cloud API",
      lines: ["Deep EASM subdomain scan", "Import previous scan history", "Choose local or remote delete"],
      badge: "External EASM",
      badgeColor: COLORS.purple,
      accentStroke: COLORS.purple,
      highlighted: isNodeOn("d3-hh-api"),
      dimmed: !isNodeOn("d3-hh-api"),
      onClick: () => jumpDiscoveryStep(1)
    });

    // Right Handoff
    drawNodeCard(layerNodes, {
      id: "d3-select", x: 734, y: 136, w: 156, h: 102,
      title: "Select Endpoints",
      lines: ["Individual or Select All", "Per-port endpoint rows", "Live selection preserved"],
      badge: "Select All / Custom",
      badgeColor: COLORS.amber,
      accentStroke: COLORS.amber,
      highlighted: isNodeOn("d3-select"),
      dimmed: !isNodeOn("d3-select"),
      onClick: () => jumpDiscoveryStep(3)
    });

    drawNodeCard(layerNodes, {
      id: "d3-batch", x: 734, y: 260, w: 156, h: 102,
      title: "Batch CBOM Queue",
      lines: ["Up to 5,000 endpoints", "6 parallel TLS workers", "Streams to Inventory"],
      badge: "1-Click Assess",
      badgeColor: COLORS.blue,
      accentStroke: COLORS.blue,
      highlighted: isNodeOn("d3-batch"),
      dimmed: !isNodeOn("d3-batch"),
      onClick: () => jumpDiscoveryStep(3)
    });

    // Paths
    drawFlowPath(layerPaths, layerLabels, {
      id: "d3-f-in-nat", d: "M 176 210 C 198 210, 196 102, 220 102",
      color: COLORS.green, arrowKey: "green", active: isFlowOn("d3-f-in-nat"),
      speed: 95, packets: 2
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "d3-f-n1", d: "M 368 102 L 380 102",
      color: COLORS.green, arrowKey: "green", active: isFlowOn("d3-f-n1"),
      speed: 75, packets: 1
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "d3-f-n2", d: "M 296 142 L 296 152",
      color: COLORS.teal, arrowKey: "teal", active: isFlowOn("d3-f-n2"),
      speed: 75, packets: 1
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "d3-f-n3", d: "M 368 195 L 380 195",
      color: COLORS.teal, arrowKey: "teal", active: isFlowOn("d3-f-n3"),
      speed: 75, packets: 1
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "d3-f-n4", d: "M 528 150 L 540 150",
      color: COLORS.green, arrowKey: "green", active: isFlowOn("d3-f-n4"),
      speed: 75, packets: 1
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "d3-f-nat-sel", d: "M 682 150 C 708 150, 708 182, 730 182",
      color: COLORS.green, arrowKey: "green", active: isFlowOn("d3-f-nat-sel"),
      speed: 95, packets: 2
    });

    drawFlowPath(layerPaths, layerLabels, {
      id: "d3-f-in-hh", d: "M 176 274 C 198 274, 198 372, 222 372",
      color: COLORS.purple, arrowKey: "purple", active: isFlowOn("d3-f-in-hh"),
      speed: 95, packets: 2
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "d3-f-hh1", d: "M 430 372 L 458 372",
      color: COLORS.purple, arrowKey: "purple", dashed: true, active: isFlowOn("d3-f-hh1"),
      speed: 85, packets: 1,
      label: "Encrypted Key", labelPos: [444, 355]
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "d3-f-hh-sel", d: "M 680 372 C 708 372, 708 206, 730 206",
      color: COLORS.purple, arrowKey: "purple", active: isFlowOn("d3-f-hh-sel"),
      speed: 105, packets: 2
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "d3-f-sel-batch", d: "M 812 238 L 812 256",
      color: COLORS.amber, arrowKey: "amber", active: isFlowOn("d3-f-sel-batch"),
      speed: 75, packets: 1
    });
  }

  /* ------------------------------------------------------------------------
     SVG Renderer 4: NIST Quantum Security Levels (CycloneDX v1.6)
     ------------------------------------------------------------------------ */
  function renderNistSvg(svg) {
    svg.innerHTML = "";
    svg.setAttribute("viewBox", "0 0 920 470");
    buildArrowDefs(svg);

    const prof = NIST_LEVEL_PROFILES[state.nistLevel] || NIST_LEVEL_PROFILES.lvl3;
    const isDark = document.documentElement.getAttribute("data-theme") !== "light";

    const layerZones = svgEl("g");
    const layerPaths = svgEl("g");
    const layerNodes = svgEl("g");
    const layerLabels = svgEl("g");
    const layerPackets = svgEl("g", { class: "fs-packet-layer" });
    svg.appendChild(layerZones);
    svg.appendChild(layerPaths);
    svg.appendChild(layerNodes);
    svg.appendChild(layerLabels);
    svg.appendChild(layerPackets);

    const toneFillLight = {
      red: "rgba(254,242,242,0.85)",
      blue: "rgba(239,246,255,0.85)",
      green: "rgba(240,253,244,0.85)",
      teal: "rgba(240,253,250,0.88)"
    }[prof.tone] || "rgba(240,253,244,0.85)";
    const toneFillDark = {
      red: "rgba(228,0,43,0.10)",
      blue: "rgba(0,113,227,0.11)",
      green: "rgba(22,163,74,0.10)",
      teal: "rgba(13,148,136,0.12)"
    }[prof.tone] || "rgba(22,163,74,0.10)";

    // Zones
    drawZone(layerZones, {
      x: 16, y: 20, w: 220, h: 430,
      label: "1. TLS Crypto Layers",
      fill: isDark ? "rgba(0,113,227,0.09)" : "rgba(239,246,255,0.75)",
      stroke: "#0071E3"
    });
    drawZone(layerZones, {
      x: 288, y: 20, w: 292, h: 430,
      label: "2. nistQuantumSecurityLevel (0–5)",
      fill: isDark ? toneFillDark : toneFillLight,
      stroke: prof.color,
      dashed: true
    });
    drawZone(layerZones, {
      x: 632, y: 20, w: 272, h: 430,
      label: "3. CycloneDX v1.6 CBOM Output",
      fill: isDark ? "rgba(124,58,237,0.09)" : "rgba(245,243,255,0.75)",
      stroke: "#7C3AED"
    });

    const isLayerOn = (id) => prof.activeLayers.indexOf(id) !== -1;

    // Left: 3 TLS Crypto Layers
    drawNodeCard(layerNodes, {
      id: "n4-kex", x: 30, y: 66, w: 192, h: 112,
      title: "Key Exchange (KEX / KEM)",
      lines: ["Protects traffic against", "Harvest Now, Decrypt Later", "(X25519 vs ML-KEM)"],
      badge: "Primary PQC Score",
      badgeColor: isLayerOn("n4-kex") ? prof.color : COLORS.slate,
      accentStroke: isLayerOn("n4-kex") ? prof.color : COLORS.blue,
      highlighted: isLayerOn("n4-kex"),
      dimmed: !isLayerOn("n4-kex")
    });

    drawNodeCard(layerNodes, {
      id: "n4-enc", x: 30, y: 196, w: 192, h: 112,
      title: "Symmetric Encryption",
      lines: ["Bulk traffic encryption", "Grover halves key search", "(AES-128 vs AES-256)"],
      badge: "Level 1 or Level 5",
      badgeColor: isLayerOn("n4-enc") ? prof.color : COLORS.slate,
      accentStroke: isLayerOn("n4-enc") ? prof.color : COLORS.teal,
      highlighted: isLayerOn("n4-enc"),
      dimmed: !isLayerOn("n4-enc")
    });

    drawNodeCard(layerNodes, {
      id: "n4-sig", x: 30, y: 326, w: 192, h: 112,
      title: "X.509 Cert & Signature",
      lines: ["Server identity & trust", "RSA / ECDSA today (L0)", "ML-DSA (FIPS 204) next"],
      badge: "Auth Roadmap",
      badgeColor: isLayerOn("n4-sig") ? prof.color : COLORS.slate,
      accentStroke: isLayerOn("n4-sig") ? prof.color : COLORS.purple,
      highlighted: isLayerOn("n4-sig"),
      dimmed: !isLayerOn("n4-sig")
    });

    // Center: 4 Clickable NIST Quantum Security Level Cards
    const levelCards = [
      {
        id: "n4-lvl0", key: "lvl0", y: 64, color: COLORS.red,
        title: "Level 0 · Quantum-Vulnerable",
        lines: ["RSA · ECDSA · X25519 · P-256", "Broken by Shor's algorithm"],
        badge: "Action: Migrate to ML-KEM"
      },
      {
        id: "n4-lvl1", key: "lvl1", y: 158, color: COLORS.blue,
        title: "Level 1 · NIST Category 1",
        lines: ["ML-KEM-512 · AES-128-GCM", "Hardness ≥ AES-128 search"],
        badge: "Baseline Quantum-Safe"
      },
      {
        id: "n4-lvl3", key: "lvl3", y: 252, color: COLORS.green,
        title: "Level 3 · NIST Category 3",
        lines: ["X25519MLKEM768 · ML-KEM-768", "Hardness ≥ AES-192 search"],
        badge: "Recommended Default"
      },
      {
        id: "n4-lvl5", key: "lvl5", y: 346, color: COLORS.teal,
        title: "Level 5 · NIST Category 5",
        lines: ["ML-KEM-1024 · AES-256 · ChaCha20", "Hardness ≥ AES-256 search"],
        badge: "Highest Assurance"
      }
    ];

    levelCards.forEach((lv) => {
      const active = lv.key === prof.id;
      drawNodeCard(layerNodes, {
        id: lv.id, x: 302, y: lv.y, w: 264, h: 82,
        title: (active ? "✓ " : "") + lv.title,
        lines: lv.lines,
        badge: active ? "SELECTED · " + lv.badge : lv.badge,
        badgeColor: active ? lv.color : COLORS.slate,
        accentStroke: lv.color,
        highlighted: active,
        dimmed: !active,
        onClick: () => selectNistLevel(lv.key, false)
      });
    });

    // Right Top: Live CycloneDX v1.6 JSON Snippet Card
    const jg = svgEl("g", { class: "fs-node is-highlighted", "data-node-id": "n4-json" });
    jg.appendChild(svgEl("rect", {
      x: 646, y: 66, width: 244, height: 238,
      class: "fs-node-card",
      stroke: prof.color,
      "stroke-width": "2"
    }));
    jg.appendChild(svgEl("rect", {
      x: 647, y: 67, width: 242, height: 4, rx: 2, fill: prof.color
    }));
    jg.appendChild(svgEl("text", { x: 658, y: 90, class: "fs-node-title" }, "algorithmProperties (JSON)"));
    jg.appendChild(svgEl("text", { x: 658, y: 107, class: "fs-node-sub" }, prof.jsonTitle));

    // Inner dark/subtle code surface
    jg.appendChild(svgEl("rect", {
      x: 656, y: 118, width: 224, height: 146, rx: 8,
      fill: isDark ? "rgba(15,23,42,0.72)" : "rgba(241,245,249,0.92)",
      stroke: isDark ? "rgba(148,163,184,0.22)" : "rgba(148,163,184,0.35)"
    }));
    prof.jsonLines.forEach((line, idx) => {
      const isHighlightLine = line.indexOf("nistQuantumSecurityLevel") !== -1;
      const ly = 139 + idx * 20;
      if (isHighlightLine) {
        jg.appendChild(svgEl("rect", {
          x: 660, y: ly - 13, width: 216, height: 19, rx: 4,
          fill: prof.color,
          opacity: "0.18"
        }));
      }
      jg.appendChild(svgEl("text", {
        x: 666, y: ly,
        class: isHighlightLine ? "fs-pill-text" : "fs-node-sub",
        fill: isHighlightLine ? prof.color : (isDark ? "#CBD5E1" : "#334155"),
        "font-family": "ui-monospace, SFMono-Regular, Menlo, monospace",
        "font-size": isHighlightLine ? "10.2" : "9.8"
      }, line));
    });

    // Bottom badge inside JSON card
    jg.appendChild(svgEl("rect", {
      x: 658, y: 276, width: 162, height: 17, rx: 8.5,
      fill: COLORS.purple, opacity: "0.14"
    }));
    jg.appendChild(svgEl("text", {
      x: 666, y: 288, class: "fs-pill-text", fill: COLORS.purple
    }, "ECMA-424 · CycloneDX 1.6"));
    layerNodes.appendChild(jg);

    // Right Bottom: Asset Inventory Badge Preview Card
    drawNodeCard(layerNodes, {
      id: "n4-badge", x: 646, y: 326, w: 244, h: 112,
      title: "Asset Inventory Display",
      lines: [
        "Badge: " + prof.badgeTitle,
        "Detail: " + prof.badgeSub,
        prof.badgeAction
      ],
      badge: "NIST " + prof.badgeTitle,
      badgeColor: prof.color,
      accentStroke: prof.color,
      highlighted: true,
      dimmed: false
    });

    // Animated Flow Paths: TLS Layers -> Selected NIST Level
    const colorKeyFor = (hex) => Object.keys(COLORS).find((k) => COLORS[k] === hex) || "blue";
    const activeKey = colorKeyFor(prof.color);

    const layerAnchors = [
      { id: "n4-kex", y: 122, flowId: "n4-f-kex" },
      { id: "n4-enc", y: 252, flowId: "n4-f-enc" },
      { id: "n4-sig", y: 382, flowId: "n4-f-sig" }
    ];
    layerAnchors.forEach((la) => {
      const on = isLayerOn(la.id);
      drawFlowPath(layerPaths, layerLabels, {
        id: la.flowId,
        d: "M 222 " + la.y + " C 260 " + la.y + ", 262 " + prof.cardY + ", 298 " + prof.cardY,
        color: on ? prof.color : COLORS.slate,
        arrowKey: on ? activeKey : "slate",
        active: on,
        speed: 95,
        packets: 2
      });
    });

    // Active NIST Level -> CycloneDX JSON card
    drawFlowPath(layerPaths, layerLabels, {
      id: "n4-f-json",
      d: "M 566 " + prof.cardY + " C 606 " + prof.cardY + ", 606 188, 642 188",
      color: prof.color,
      arrowKey: activeKey,
      active: true,
      speed: 105,
      packets: 2,
      label: "Level " + prof.level,
      labelPos: [604, Math.round((prof.cardY + 188) / 2) - 12]
    });

    // JSON card -> Asset Inventory Badge card
    drawFlowPath(layerPaths, layerLabels, {
      id: "n4-f-badge",
      d: "M 768 304 L 768 322",
      color: prof.color,
      arrowKey: activeKey,
      active: true,
      speed: 75,
      packets: 1
    });
  }

  /* ------------------------------------------------------------------------
     Smooth 60fps Packet Animation Engine (SVG getPointAtLength)
     ------------------------------------------------------------------------ */
  let animFrameId = null;
  let lastTick = 0;
  let animPackets = [];

  function rebuildPackets(svg) {
    animPackets = [];
    const layer = svg.querySelector(".fs-packet-layer");
    if (!layer) return;
    layer.innerHTML = "";

    const paths = svg.querySelectorAll('.fs-flow-path[data-active="true"]');
    paths.forEach((p) => {
      let totalLen = 0;
      try {
        totalLen = p.getTotalLength();
      } catch (_) {
        return;
      }
      if (!totalLen || totalLen < 12) return;

      const count = Math.max(1, parseInt(p.getAttribute("data-packets") || "2", 10));
      const speed = parseFloat(p.getAttribute("data-speed") || "95");
      const color = p.getAttribute("data-color") || COLORS.blue;

      for (let i = 0; i < count; i++) {
        const g = svgEl("g");
        const halo = svgEl("circle", {
          r: "6.5",
          fill: color,
          opacity: "0.24"
        });
        const dot = svgEl("circle", {
          r: "3.6",
          fill: color,
          stroke: "#FFFFFF",
          "stroke-width": "1.2"
        });
        g.appendChild(halo);
        g.appendChild(dot);
        layer.appendChild(g);

        animPackets.push({
          path: p,
          node: g,
          totalLen: totalLen,
          speed: speed,
          offset: (totalLen / count) * i
        });
      }
    });

    positionPackets(0);
  }

  function positionPackets(dtSec) {
    for (let i = 0; i < animPackets.length; i++) {
      const pk = animPackets[i];
      pk.offset = (pk.offset + pk.speed * dtSec) % pk.totalLen;
      try {
        const pt = pk.path.getPointAtLength(pk.offset);
        pk.node.setAttribute("transform", "translate(" + pt.x.toFixed(1) + "," + pt.y.toFixed(1) + ")");
      } catch (_) {}
    }
  }

  function animLoop(ts) {
    const panel = document.querySelector('[data-panel="guide"]');
    const isVisible = panel && !panel.hidden;
    if (isVisible && state.playing && animPackets.length > 0) {
      if (!lastTick) lastTick = ts;
      const dt = Math.min(0.05, (ts - lastTick) / 1000);
      lastTick = ts;
      positionPackets(dt);
    } else {
      lastTick = 0;
    }
    animFrameId = window.requestAnimationFrame(animLoop);
  }

  /* ------------------------------------------------------------------------
     UI Update & Rendering
     ------------------------------------------------------------------------ */
  function getScenarioMeta() {
    if (state.scenario === "workflow") {
      if (state.wfWalkthrough) {
        const s = WORKFLOW_STEPS[state.wfStep];
        return {
          headline: "Harvest now, decrypt later. Which endpoints are ready?",
          subtitle: "Discover TLS assets across any port, probe ML-KEM & TLS 1.0–1.3, classify server policy, and export Level-2 CycloneDX 1.6 CBOMs.",
          kicker: s.kicker,
          title: s.title,
          accent: s.accent,
          paragraphs: s.paragraphs,
          calloutLabel: s.calloutLabel,
          callout: s.callout,
          totalSteps: WORKFLOW_STEPS.length,
          currentStep: state.wfStep,
          inWalkthrough: true
        };
      }
      return {
        headline: "Harvest now, decrypt later. Which endpoints are ready?",
        subtitle: "Discover TLS assets across any port, probe ML-KEM & TLS 1.0–1.3, classify server policy, and export Level-2 CycloneDX 1.6 CBOMs.",
        kicker: "END-TO-END PLATFORM",
        title: "PQC Readiness & CBOM Generator",
        accent: "red",
        paragraphs: [
          "<strong>Cryptographic Bill of Materials (CBOM) Generator</strong> actively assesses internet-facing and internal TLS endpoints across standard or custom ports for Post-Quantum Cryptography (NIST ML-KEM) readiness and deprecated TLS 1.0/1.1 exposure.",
          "Six parallel workers execute real <strong>OpenSSL 3.5.7 + oqsprovider</strong> handshakes to classify 4 server policies and assign each algorithm's CycloneDX v1.6 <code>nistQuantumSecurityLevel</code> (<strong>0</strong> = Quantum-Vulnerable, <strong>1</strong> = ML-KEM-512, <strong>3</strong> = ML-KEM-768, <strong>5</strong> = ML-KEM-1024), then export <strong>Level-2 CBOMs</strong> and <strong>Executive PDF reports</strong>."
        ],
        calloutLabel: "INTERACTIVE PRESENTATION TIP",
        callout: "Click any component in the diagram to inspect that stage, or launch the 5-step Guided Walkthrough below.",
        totalSteps: WORKFLOW_STEPS.length,
        currentStep: state.wfStep,
        inWalkthrough: false
      };
    }

    if (state.scenario === "probing") {
      const p = PROBE_PROFILES[state.probeProfile];
      const idx = PROBE_ORDER.indexOf(state.probeProfile);
      return {
        headline: 'Not all "PQC-enabled" servers behave the same.',
        subtitle: "Toggle a target server profile below to see how 3 active TLS 1.3 probes distinguish PQC only, PQC first (legacy fallback), Client-driven PQC, and Classical Only.",
        kicker: p.kicker,
        title: p.title,
        accent: p.accent,
        paragraphs: p.paragraphs,
        calloutLabel: p.calloutLabel,
        callout: p.callout,
        totalSteps: PROBE_ORDER.length,
        currentStep: idx,
        inWalkthrough: state.probeWalkthrough
      };
    }

    if (state.scenario === "nist") {
      const n = NIST_LEVEL_PROFILES[state.nistLevel] || NIST_LEVEL_PROFILES.lvl3;
      const idx = NIST_LEVEL_ORDER.indexOf(n.id);
      return {
        headline: "What is nistQuantumSecurityLevel (0–5) in CycloneDX v1.6?",
        subtitle: "Select a NIST PQC security category below to see how TLS key exchange, encryption, and X.509 certificates are graded inside your CBOM and Asset Inventory.",
        kicker: n.kicker,
        title: n.title,
        accent: n.accent,
        paragraphs: n.paragraphs,
        calloutLabel: n.calloutLabel,
        callout: n.callout,
        totalSteps: NIST_LEVEL_ORDER.length,
        currentStep: idx,
        inWalkthrough: state.nistWalkthrough
      };
    }

    // discovery
    if (state.discWalkthrough) {
      const s = DISCOVERY_STEPS[state.discStep];
      return {
        headline: "You cannot migrate cryptography you have not discovered.",
        subtitle: "Use XC Recon (BYOK) inside Generate CBOM to discover HTTPS subdomains across your root domain — Built-in Fast Recon coming soon.",
        kicker: s.kicker,
        title: s.title,
        accent: s.accent,
        paragraphs: s.paragraphs,
        calloutLabel: s.calloutLabel,
        callout: s.callout,
        totalSteps: DISCOVERY_STEPS.length,
        currentStep: state.discStep,
        inWalkthrough: true
      };
    }
    const modeHeadline = state.discMode === "native"
      ? "Built-in Fast Recon (Coming Soon)"
      : state.discMode === "heyhack"
        ? "XC Recon (Per-User Encrypted BYOK)"
        : "XC Recon & Upcoming Built-in Recon";
    const modeParagraphs = state.discMode === "native"
      ? [
          "<strong>Built-in Fast Recon</strong> is currently marked <em>Soon</em> inside the Generate CBOM → XC Recon tab.",
          "Once released, it will combine 4 parallel CT Log &amp; OSINT feeds, wildcard-safe DNS brute-forcing, port 443 liveness probes, and TLS certificate SAN mining with zero external credentials."
        ]
      : state.discMode === "heyhack"
        ? [
            "<strong>XC Recon (BYOK)</strong> connects to external EASM deep discovery using each analyst's own API key — never a shared server secret.",
            "Keys are encrypted at rest with <strong>AES-128-CBC + HMAC-SHA256</strong> with a 30-day automatic expiry and can also import previously completed domain scans."
          ]
        : [
            "<strong>XC Recon</strong> is integrated directly inside <code>Generate CBOM</code> so analysts can switch between Direct FQDN/IP scanning and subdomain discovery with custom ports without leaving the workspace.",
            "Selected endpoints stay preserved during live status updates and flow straight into the 5,000-target parallel CBOM assessment queue."
          ];
    return {
      headline: "You cannot migrate cryptography you have not discovered.",
      subtitle: "Use XC Recon (BYOK) inside Generate CBOM to map HTTPS endpoints across your root domain — Built-in Fast Recon coming soon.",
      kicker: "SURFACE DISCOVERY",
      title: modeHeadline,
      accent: state.discMode === "heyhack" ? "purple" : "green",
      paragraphs: modeParagraphs,
      calloutLabel: "SEAMLESS HANDOFF",
      callout: "Every discovered HTTPS endpoint can be batch-assessed for ML-KEM readiness in a single click.",
      totalSteps: DISCOVERY_STEPS.length,
      currentStep: state.discStep,
      inWalkthrough: false
    };
  }

  function renderLegend(container) {
    container.innerHTML = "";
    const addSection = (txt) => container.appendChild(el("div", { className: "fs-legend-section" }, txt));
    const addDotItem = (color, txt) => {
      const row = el("div", { className: "fs-legend-item" });
      const d = el("span", { className: "fs-legend-dot" });
      d.style.background = color;
      row.appendChild(d);
      row.appendChild(document.createTextNode(txt));
      container.appendChild(row);
    };
    const addLineItem = (color, txt, dashed) => {
      const row = el("div", { className: "fs-legend-item" });
      const l = el("span", { className: "fs-legend-line" + (dashed ? " dashed" : "") });
      l.style.color = color;
      row.appendChild(l);
      row.appendChild(document.createTextNode(txt));
      container.appendChild(row);
    };

    if (state.scenario === "workflow") {
      addSection("Zones");
      addDotItem(COLORS.amber, "Input & XC Recon");
      addDotItem(COLORS.blue, "PQC CBOM Engine");
      addDotItem(COLORS.slate, "Target TLS Ports");
      addDotItem(COLORS.green, "CBOM & Report Output");
      addSection("Flows");
      addLineItem(COLORS.green, "ML-KEM Hybrid Probe", false);
      addLineItem(COLORS.amber, "HRR / Cert Response", true);
      addLineItem(COLORS.purple, "Verdict & Reports", false);
    } else if (state.scenario === "probing") {
      addSection("Inventory Filter Levels");
      addDotItem(COLORS.green, "PQC only");
      addDotItem(COLORS.yellow, "PQC first (legacy fallback)");
      addDotItem(COLORS.orange, "Client-driven PQC");
      addDotItem(COLORS.red, "Classical Only");
      addSection("Probe Signals");
      addLineItem(COLORS.green, "ML-KEM Accepted", false);
      addLineItem(COLORS.yellow, "HelloRetryRequest (HRR)", true);
      addLineItem(COLORS.red, "Handshake Rejected", false);
    } else if (state.scenario === "nist") {
      addSection("NIST Quantum Scale (0–5)");
      addDotItem(COLORS.red, "Level 0: Vulnerable (RSA/ECC)");
      addDotItem(COLORS.blue, "Level 1: ML-KEM-512 / AES-128");
      addDotItem(COLORS.green, "Level 3: ML-KEM-768 (Default)");
      addDotItem(COLORS.teal, "Level 5: ML-KEM-1024 / AES-256");
      addSection("Standards");
      addDotItem(COLORS.purple, "CycloneDX v1.6 (ECMA-424)");
      addDotItem(COLORS.slate, "NIST FIPS 203 & SP 800-57");
    } else {
      addSection("Discovery Engines");
      addDotItem(COLORS.purple, "XC Recon (Active BYOK)");
      addDotItem(COLORS.slate, "Built-in Recon (Soon)");
      addDotItem(COLORS.amber, "Batch Queue Handoff");
      addSection("Credentials");
      addLineItem(COLORS.purple, "AES+HMAC BYOK Key", true);
    }
  }

  function renderInteractiveBar(container) {
    container.innerHTML = "";
    if (state.scenario === "workflow") {
      container.appendChild(el("span", { className: "fs-interactive-label" }, "Inspect Stage:"));
      const allBtn = el("button", {
        type: "button",
        className: "fs-sim-btn" + (!state.wfWalkthrough ? " active" : ""),
        dataset: { tone: "blue" }
      }, "All Flows");
      allBtn.addEventListener("click", () => {
        state.wfWalkthrough = false;
        renderAll();
      });
      container.appendChild(allBtn);

      WORKFLOW_STEPS.forEach((step, idx) => {
        const isActive = state.wfWalkthrough && state.wfStep === idx;
        const btn = el("button", {
          type: "button",
          className: "fs-sim-btn" + (isActive ? " active" : ""),
          dataset: { tone: step.accent === "purple" ? "blue" : step.accent }
        }, step.shortLabel);
        btn.addEventListener("click", () => jumpWorkflowStep(idx));
        container.appendChild(btn);
      });
      return;
    }

    if (state.scenario === "probing") {
      container.appendChild(el("span", { className: "fs-interactive-label" }, "Simulate Target Server:"));
      PROBE_ORDER.forEach((key) => {
        const p = PROBE_PROFILES[key];
        const btn = el("button", {
          type: "button",
          className: "fs-sim-btn" + (state.probeProfile === key ? " active" : ""),
          dataset: { tone: p.tone }
        });
        const dot = el("span", { className: "fs-sim-dot" });
        dot.style.background = COLORS[p.tone];
        btn.appendChild(dot);
        btn.appendChild(document.createTextNode(p.label));
        btn.addEventListener("click", () => selectProbeProfile(key, false));
        container.appendChild(btn);
      });
      return;
    }

    if (state.scenario === "nist") {
      container.appendChild(el("span", { className: "fs-interactive-label" }, "Inspect NIST Level:"));
      NIST_LEVEL_ORDER.forEach((key) => {
        const n = NIST_LEVEL_PROFILES[key];
        const btn = el("button", {
          type: "button",
          className: "fs-sim-btn" + (state.nistLevel === key ? " active" : ""),
          dataset: { tone: n.tone }
        });
        const dot = el("span", { className: "fs-sim-dot" });
        dot.style.background = n.color;
        btn.appendChild(dot);
        btn.appendChild(document.createTextNode(n.label));
        btn.addEventListener("click", () => selectNistLevel(key, false));
        container.appendChild(btn);
      });
      return;
    }

    // discovery
    container.appendChild(el("span", { className: "fs-interactive-label" }, "Discovery Mode:"));
    const modes = [
      { key: "heyhack", label: "🔑 XC Recon (Active BYOK)",   tone: "blue" },
      { key: "native",  label: "Built-in Fast Recon (Soon)",  tone: "amber" },
      { key: "both",    label: "Compare Both Pipelines",      tone: "green" }
    ];
    modes.forEach((m) => {
      const active = !state.discWalkthrough && state.discMode === m.key;
      const btn = el("button", {
        type: "button",
        className: "fs-sim-btn" + (active ? " active" : ""),
        dataset: { tone: m.tone }
      }, m.label);
      btn.addEventListener("click", () => {
        state.discWalkthrough = false;
        state.discMode = m.key;
        renderAll();
      });
      container.appendChild(btn);
    });
  }

  /* ------------------------------------------------------------------------
     State Actions
     ------------------------------------------------------------------------ */
  function jumpWorkflowStep(idx) {
    state.scenario = "workflow";
    state.wfWalkthrough = true;
    state.wfStep = Math.max(0, Math.min(WORKFLOW_STEPS.length - 1, idx));
    state.narrativeCollapsed = false;
    renderAll();
  }

  function selectProbeProfile(key, keepWalkthrough) {
    if (!PROBE_PROFILES[key]) return;
    state.scenario = "probing";
    state.probeProfile = key;
    if (!keepWalkthrough) state.probeWalkthrough = false;
    renderAll();
  }

  function jumpDiscoveryStep(idx) {
    state.scenario = "discovery";
    state.discWalkthrough = true;
    state.discStep = Math.max(0, Math.min(DISCOVERY_STEPS.length - 1, idx));
    state.narrativeCollapsed = false;
    renderAll();
  }

  function selectNistLevel(key, keepWalkthrough) {
    if (!NIST_LEVEL_PROFILES[key]) return;
    state.scenario = "nist";
    state.nistLevel = key;
    if (!keepWalkthrough) state.nistWalkthrough = false;
    renderAll();
  }

  function startWalkthrough() {
    state.narrativeCollapsed = false;
    if (state.scenario === "workflow") {
      state.wfWalkthrough = true;
      state.wfStep = 0;
    } else if (state.scenario === "probing") {
      state.probeWalkthrough = true;
      state.probeProfile = PROBE_ORDER[0];
    } else if (state.scenario === "nist") {
      state.nistWalkthrough = true;
      state.nistLevel = NIST_LEVEL_ORDER[0];
    } else {
      state.discWalkthrough = true;
      state.discStep = 0;
    }
    renderAll();
  }

  function showFullDiagram() {
    if (state.scenario === "workflow") {
      state.wfWalkthrough = false;
    } else if (state.scenario === "probing") {
      state.probeWalkthrough = false;
    } else if (state.scenario === "nist") {
      state.nistWalkthrough = false;
    } else {
      state.discWalkthrough = false;
      state.discMode = "both";
    }
    renderAll();
  }

  function stepDelta(delta) {
    if (state.scenario === "workflow") {
      state.wfWalkthrough = true;
      state.wfStep = Math.max(0, Math.min(WORKFLOW_STEPS.length - 1, state.wfStep + delta));
    } else if (state.scenario === "probing") {
      const idx = PROBE_ORDER.indexOf(state.probeProfile);
      const next = Math.max(0, Math.min(PROBE_ORDER.length - 1, idx + delta));
      state.probeProfile = PROBE_ORDER[next];
    } else if (state.scenario === "nist") {
      const idx = NIST_LEVEL_ORDER.indexOf(state.nistLevel);
      const next = Math.max(0, Math.min(NIST_LEVEL_ORDER.length - 1, idx + delta));
      state.nistLevel = NIST_LEVEL_ORDER[next];
    } else {
      state.discWalkthrough = true;
      state.discStep = Math.max(0, Math.min(DISCOVERY_STEPS.length - 1, state.discStep + delta));
    }
    renderAll();
  }

  function resetScenario() {
    state.playing = true;
    state.narrativeCollapsed = false;
    if (state.scenario === "workflow") {
      state.wfWalkthrough = false;
      state.wfStep = 0;
      state.mockTarget = "www.example.go.th";
      state.mockTargetCustomized = false;
      state.mockRoot = "example.go.th";
      state.mockSource = "direct";
    } else if (state.scenario === "probing") {
      state.probeWalkthrough = false;
      state.probeProfile = "server_preference";
    } else if (state.scenario === "nist") {
      state.nistWalkthrough = false;
      state.nistLevel = "lvl3";
    } else {
      state.discWalkthrough = false;
      state.discStep = 0;
      state.discMode = "heyhack";
    }
    renderAll();
  }

  function setPresenting(on) {
    state.presenting = Boolean(on);
    document.body.classList.toggle("fs-presenting", state.presenting);
    const btn = document.getElementById("fs-present-btn");
    if (btn) {
      btn.textContent = state.presenting ? "✕ Exit Presentation" : "⛶ Present";
    }
  }

  /* ------------------------------------------------------------------------
     Master Render
     ------------------------------------------------------------------------ */
  function renderAll() {
    const root = document.getElementById("fs-guide-root");
    if (!root) return;

    // Scenario tabs
    root.querySelectorAll(".fs-scenario-tab").forEach((tab) => {
      const on = tab.getAttribute("data-scenario") === state.scenario;
      tab.classList.toggle("active", on);
      tab.setAttribute("aria-selected", on ? "true" : "false");
    });

    // Play/Pause button
    const playBtn = document.getElementById("fs-play-btn");
    if (playBtn) {
      playBtn.textContent = state.playing ? "⏸ Pause flow" : "▶ Play flow";
      playBtn.classList.toggle("paused", !state.playing);
    }

    // Stage collapse state
    const stage = document.getElementById("fs-stage");
    const narrativeCard = document.getElementById("fs-narrative-card");
    const reopenBtn = document.getElementById("fs-reopen-narrative");
    if (stage && narrativeCard && reopenBtn) {
      stage.classList.toggle("narrative-collapsed", state.narrativeCollapsed);
      narrativeCard.hidden = state.narrativeCollapsed;
      reopenBtn.hidden = !state.narrativeCollapsed;
    }

    // Metadata & Narrative Card
    const meta = getScenarioMeta();
    const headlineEl = document.getElementById("fs-headline");
    const subtitleEl = document.getElementById("fs-subtitle");
    if (headlineEl) headlineEl.textContent = meta.headline;
    if (subtitleEl) subtitleEl.textContent = meta.subtitle;

    if (narrativeCard) {
      narrativeCard.setAttribute("data-accent", meta.accent);
    }
    const kickerEl = document.getElementById("fs-kicker");
    const titleEl = document.getElementById("fs-narrative-title");
    const bodyEl = document.getElementById("fs-narrative-body");
    if (kickerEl) kickerEl.textContent = meta.kicker;
    if (titleEl) titleEl.textContent = meta.title;
    if (bodyEl) {
      bodyEl.innerHTML = "";
      meta.paragraphs.forEach((html) => {
        const p = document.createElement("p");
        p.innerHTML = html;
        bodyEl.appendChild(p);
      });
      if (meta.callout) {
        const box = el("div", { className: "fs-callout-box" });
        box.appendChild(el("div", { className: "fs-callout-label" }, meta.calloutLabel || "KEY TAKEAWAY"));
        box.appendChild(document.createTextNode(meta.callout));
        bodyEl.appendChild(box);
      }
    }

    // Step bar inside Narrative Card
    const stepBar = document.getElementById("fs-step-bar");
    const stepDots = document.getElementById("fs-step-dots");
    const prevBtn = document.getElementById("fs-step-prev");
    const nextBtn = document.getElementById("fs-step-next");
    const showStepBar = meta.inWalkthrough || state.scenario === "probing" || state.scenario === "nist";

    if (stepBar && stepDots && prevBtn && nextBtn) {
      stepBar.hidden = !showStepBar;
      if (showStepBar) {
        stepDots.innerHTML = "";
        for (let i = 0; i < meta.totalSteps; i++) {
          const dot = el("button", {
            type: "button",
            className: "fs-step-dot" + (i === meta.currentStep ? " active" : ""),
            "aria-label": "Go to step " + (i + 1)
          });
          dot.addEventListener("click", () => {
            if (state.scenario === "workflow") jumpWorkflowStep(i);
            else if (state.scenario === "probing") selectProbeProfile(PROBE_ORDER[i], state.probeWalkthrough);
            else if (state.scenario === "nist") selectNistLevel(NIST_LEVEL_ORDER[i], state.nistWalkthrough);
            else jumpDiscoveryStep(i);
          });
          stepDots.appendChild(dot);
        }
        prevBtn.disabled = meta.currentStep <= 0;
        nextBtn.disabled = meta.currentStep >= meta.totalSteps - 1;
      }
    }

    // Walkthrough CTA button
    const wtBtn = document.getElementById("fs-walkthrough-btn");
    if (wtBtn) {
      wtBtn.classList.toggle("active", meta.inWalkthrough);
      wtBtn.textContent = meta.inWalkthrough
        ? "↺ Restart walkthrough · " + meta.totalSteps + " steps"
        : "▶ Guided walkthrough · " + meta.totalSteps + " steps";
    }

    // Interactive Control Strip
    const bar = document.getElementById("fs-interactive-bar");
    if (bar) renderInteractiveBar(bar);

    // Legend
    const legendBody = document.getElementById("fs-legend-body");
    if (legendBody) {
      legendBody.hidden = !state.legendOpen;
      renderLegend(legendBody);
    }

    // SVG Diagram
    const svg = document.getElementById("fs-diagram-svg");
    if (svg) {
      if (state.scenario === "workflow") renderWorkflowSvg(svg);
      else if (state.scenario === "probing") renderProbingSvg(svg);
      else if (state.scenario === "nist") renderNistSvg(svg);
      else renderDiscoverySvg(svg);
      rebuildPackets(svg);
    }
  }

  /* ------------------------------------------------------------------------
     Initialization & Event Wiring
     ------------------------------------------------------------------------ */
  function initGuide() {
    const root = document.getElementById("fs-guide-root");
    if (!root) return;

    root.querySelectorAll(".fs-scenario-tab").forEach((tab) => {
      tab.addEventListener("click", () => {
        const sc = tab.getAttribute("data-scenario");
        if (!sc || sc === state.scenario) return;
        state.scenario = sc;
        renderAll();
      });
    });

    const playBtn = document.getElementById("fs-play-btn");
    if (playBtn) {
      playBtn.addEventListener("click", () => {
        state.playing = !state.playing;
        renderAll();
      });
    }

    const resetBtn = document.getElementById("fs-reset-btn");
    if (resetBtn) resetBtn.addEventListener("click", resetScenario);

    const presentBtn = document.getElementById("fs-present-btn");
    if (presentBtn) {
      presentBtn.addEventListener("click", () => setPresenting(!state.presenting));
    }

    const collapseBtn = document.getElementById("fs-collapse-narrative");
    if (collapseBtn) {
      collapseBtn.addEventListener("click", () => {
        state.narrativeCollapsed = true;
        renderAll();
      });
    }

    const reopenBtn = document.getElementById("fs-reopen-narrative");
    if (reopenBtn) {
      reopenBtn.addEventListener("click", () => {
        state.narrativeCollapsed = false;
        renderAll();
      });
    }

    const wtBtn = document.getElementById("fs-walkthrough-btn");
    if (wtBtn) wtBtn.addEventListener("click", startWalkthrough);

    const fullBtn = document.getElementById("fs-full-btn");
    if (fullBtn) fullBtn.addEventListener("click", showFullDiagram);

    const prevBtn = document.getElementById("fs-step-prev");
    if (prevBtn) prevBtn.addEventListener("click", () => stepDelta(-1));

    const nextBtn = document.getElementById("fs-step-next");
    if (nextBtn) nextBtn.addEventListener("click", () => stepDelta(1));

    const legendToggle = document.getElementById("fs-legend-toggle");
    if (legendToggle) {
      legendToggle.addEventListener("click", () => {
        state.legendOpen = !state.legendOpen;
        const chev = document.getElementById("fs-legend-chevron");
        if (chev) chev.textContent = state.legendOpen ? "▾" : "▸";
        renderAll();
      });
    }

    // Re-render SVG zone fills when theme changes (Light <-> Dark)
    const themeObserver = new MutationObserver(() => renderAll());
    themeObserver.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["data-theme"]
    });

    // Exit presentation mode if user navigates away from guide tab
    document.addEventListener("wss:navchange", (ev) => {
      const view = ev && ev.detail ? ev.detail.view : "";
      document.body.classList.toggle("fs-guide-active", view === "guide");
      if (view !== "guide" && state.presenting) {
        setPresenting(false);
      }
      if (view === "guide") {
        renderAll();
      }
    });

    const initialPanel = document.querySelector('[data-panel="guide"]');
    if (initialPanel && !initialPanel.hidden) {
      document.body.classList.add("fs-guide-active");
    }

    // Keyboard shortcuts when How It Works is active
    document.addEventListener("keydown", (ev) => {
      const panel = document.querySelector('[data-panel="guide"]');
      if (!panel || panel.hidden) return;
      const tag = (ev.target && ev.target.tagName) ? ev.target.tagName.toUpperCase() : "";
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;

      if (ev.key === "Escape" && state.presenting) {
        setPresenting(false);
      } else if (ev.key === "ArrowRight") {
        ev.preventDefault();
        stepDelta(1);
      } else if (ev.key === "ArrowLeft") {
        ev.preventDefault();
        stepDelta(-1);
      } else if (ev.key === " " && !ev.ctrlKey && !ev.metaKey) {
        ev.preventDefault();
        state.playing = !state.playing;
        renderAll();
      }
    });

    renderAll();
    if (!animFrameId) {
      animFrameId = window.requestAnimationFrame(animLoop);
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initGuide);
  } else {
    initGuide();
  }
})();
