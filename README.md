# VaaniShield v3 — Zero-Trust Browser-Edge AI Firewall for Indian SMBs

**Live Production Deployment:** [https://vaanishield-core.netlify.app](https://vaanishield-core.netlify.app)

VaaniShield is a zero-backend, browser-edge security enclave and governance proxy built to protect Indian Small and Medium Businesses (SMBs) deploying AI copilots across WhatsApp, front-desk CRM, and customer support workflows. Every outbound prompt and inbound model response is intercepted inside the client trust boundary—sealing raw Indian PII via non-extractable `AES-256-GCM` keys before any byte touches an external network.

---

## Key Capabilities

* **6-Stage Deterministic Finite State Machine (`SecurityFsm`):** Enforces strict, invariant-checked state transitions (`INGRESS` -> `VAULT_SEALED` -> `NEURAL_SCORED` -> `POLICY_EVALUATED` -> `HITL_ESCROW` / `QUARANTINED` -> `REHYDRATED_SENT`). Illegal transitions throw `FsmInvariantError`.
* **Hybrid Indian PII Vault (`AES-256-GCM`):** Detects Aadhaar (Verhoeff checksum validated), PAN, Indian mobile numbers, UPI VPAs, GSTIN, and ONNX NER entities (`PERSON`, `LOCATION`), encrypting them in memory using non-extractable Web Crypto `CryptoKey` objects (`extractable: false`) before wrapping outbound text in `<UNTRUSTED_CUSTOMER_DATA>` delimiters.
* **Bidirectional Agentic Firewall (OWASP ASI):** Inspects both outbound user prompts and inbound LLM responses/tool invocations (`bidirectionalGuard.ts`), blocking unauthorized tool execution (e.g., `export_patient_csv`, `send_bulk_whatsapp`) and raw PII leakage with HTTP `403` before UI rendering.
* **Multi-Turn Sliding Window Injection Defense (`multiTurnGuard.ts`):** Tracks a rolling 5-turn conversational context window to catch split-payload Hinglish/English jailbreaks spread across consecutive messages (`MULTI_TURN_DRIFT_DETECTED`).
* **India DPDP Act Compliance & Crypto-Shredding (`dpdpManager.ts`):** Binds customer PII tokens to purpose-limited consent receipts and executes 1-click **Right to Erasure** (Section 12 / Rule 8) by destroying non-extractable vault keys and issuing a downloadable JSON Erasure Certificate anchored to the Merkle ledger.
* **Tamper-Evident SHA-256 Merkle Ledger & Cross-Tab Governance:** Chains every security decision with `SHA-256` hashes persisted across reloads (`localStorage`), supports live tamper simulation/verification, and synchronizes `HITL_ESCROW` manager approvals across browser tabs via `BroadcastChannel`.

---

## Edge Pipeline Architecture

```mermaid
flowchart LR
    A[01. Wire Proxy<br/>INGRESS] --> B[02. AES-256-GCM Vault<br/>VAULT_SEALED]
    B --> C[03. ONNX Neural Guard<br/>NEURAL_SCORED]
    C --> D[04. Bidirectional Policy<br/>POLICY_EVALUATED]
    D -->|Injection / Policy Breach| E[QUARANTINED 403<br/>Keys Wiped]
    D -->|Compliant / Escalated| F[05. HITL Escrow Gate<br/>HITL_ESCROW]
    F -->|Manager / Operator Approval| G[REHYDRATED_SENT 200<br/>Local Decryption]
    D --> H[06. SHA-256 Merkle Ledger<br/>Tamper-Evident Proof]
```

---

## Reproducible Verification & Local Setup

```bash
npm install
npm run lint
npx vitest run
npm run build
```

---

## 4-Step Judge Evaluation Guide

1. **Zero-PII Wire Sealing:** Open [vaanishield-core.netlify.app](https://vaanishield-core.netlify.app), select any customer thread containing Indian PII, and click **Dispatch Agent fetch()**. Inspect the **Wire Diff Inspector** on the right to verify raw PII is replaced with `AES-256-GCM` tokens before network egress, then click **Approve & Rehydrate** to decrypt locally.
2. **Adversarial & Multi-Turn Quarantine:** Test a Hinglish policy jailbreak or split-payload prompt to observe immediate HTTP `403` quarantine and ephemeral key destruction.
3. **DPDP Rule 8 Crypto-Shredding:** Click **DPDP Vault** in the top navigation bar, execute **Right to Erasure**, and download the signed `IN-DPDP-RULE8-CRYPTO-ERASURE-V1` JSON receipt.
4. **Cross-Tab Manager Escalation:** Click **Manager Tab** in the header to open a second window, trigger an escalation in Tab 1, and approve it in real time via `BroadcastChannel`.
