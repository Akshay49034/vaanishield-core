# VaaniShield — Zero-Trust Multilingual GRC Gateway

**ActTrident AI Hackathon 2026 · Governance, Risk & Compliance (GRC) Track**

VaaniShield is a browser-edge Zero-Trust security and compliance firewall for multilingual (Hindi, Hinglish, and English) voice and text workflows. It ensures raw PII never leaves the client trust boundary while governing AI-extracted intents through a deterministic 5-stage Finite State Machine (FSM) and a tamper-evident SHA-256 hash-chained audit ledger.

## Core Architecture & Design Patterns
- **Proxy / Tokenizer Vault (`src/core/piiVault.ts`):** Masks Indian PII (`NATIONAL_ID` via Verhoeff checksum, `PAN`, `PHONE`, `UPI`, `GSTIN`) into reversible placeholders in browser memory (`<5ms`) before any external LLM call.
- **Deterministic 5-Stage FSM (`src/core/fsmOrchestrator.ts`):** Enforces `INTAKE → PII_SCRUB → POLICY_EVAL → HITL_GATE → EXECUTE` to mitigate OWASP LLM01 (Prompt Injection) and OWASP LLM08 (Excessive Agency).
- **Strategy / Plugin Policy Packs (`src/policies/`):** Hot-swappable JSON domain rules (`clinicPack.json`, `realEstatePack.json`, `msmePack.json`).
- **Hash-Chained Audit Ledger (`src/core/auditLedger.ts`):** Uses the native Web Crypto API (`SHA-256`) to link every state transition via `prevHash`, complete with tamper detection and JSON proof export.

## Adversarial Benchmarks (`npx vitest run`)
- **0% Raw PII Leakage:** Verified across Indian phone, PAN, GSTIN, UPI, and Verhoeff-validated IDs.
- **OWASP LLM01 & LLM08 Enforcement:** Blocks English and Hinglish prompt-injection attempts before external LLM invocation.
- **< 150ms Deterministic Latency:** Full local pipeline executes in ~6ms in browser/edge runtime.
