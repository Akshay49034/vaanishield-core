# VaaniShield v2 — Zero-Trust Multilingual GRC & Neural Security Observatory

## 1. High-Level Design (HLD)

VaaniShield v2 enforces a **strict browser-edge trust boundary** so raw Indian PII never reaches external LLM/agent endpoints and adversarial payloads (English, Hinglish, Base64, Unicode zero-width obfuscation) are quarantined before network transmission.

```
+---------------------------------------------------------------------------------------------------+
|                                   CLIENT TRUST BOUNDARY (BROWSER)                                 |
|                                                                                                   |
|  [Staff Desk / Sahayak Copilot]                                                                   |
|        |  POST /api/agent-dispatch (or Gemini/OpenAI)                                             |
|        v                                                                                          |
|  +---------------------------+      +----------------------------------------------------------+  |
|  |  01. Fetch Wire Proxy     | ---> |  02. Non-Extractable AES-256-GCM PII Vault               |  |
|  |  (src/proxy/              |      |  - Web Crypto generateKey(..., extractable=false)        |  |
|  |   fetchInterceptor.ts)    |      |  - Verhoeff (NATIONAL_ID) + Regex + ONNX NER spans       |  |
|  +---------------------------+      |  - Stores ONLY { iv, ArrayBuffer ciphertext }            |  |
|        |                            +----------------------------------------------------------+  |
|        |                                         |                                                |
|        |                                         v                                                |
|        |                            +----------------------------------------------------------+  |
|        |                            |  03. Off-Thread ONNX Neural Worker (WebGPU / WASM)       |  |
|        |                            |  - ProtectAI/deberta-v3-base-prompt-injection-v2         |  |
|        |                            |  - Xenova/bert-base-NER (PER / LOC)                      |  |
|        |                            +----------------------------------------------------------+  |
|        |                                         |                                                |
|        |                                         v                                                |
|        |                            +----------------------------------------------------------+  |
|        |                            |  04. Deterministic Policy Graph & Security FSM           |  |
|        |                            |  - Checks neural score <= 0.75 + NFKC/Base64 signatures  |  |
|        |                            |  - Enforces allowedActions[] & maxAutoDiscountPercent    |  |
|        |                            +----------------------------------------------------------+  |
|        |                                   /                                    \                 |
|        |                        [VIOLATION]                                   [COMPLIANT]         |
|        |                            /                                              \              |
|        |                           v                                                v             |
|        |             +-------------------------+                    +--------------------------+  |
|        |             | 05a. QUARANTINED (403)  |                    | 05b. HITL_ESCROW (202)   |  |
|        |             | - Abort pre-network     |                    | - Scrubbed XML payload   |  |
|        |             | - destroyVault() wipes  |                    | - Decrypts ONLY on HITL  |  |
|        |             |   ephemeral AES-GCM key |                    |   approval -> SENT (200) |  |
|        |             +-------------------------+                    +--------------------------+  |
|        |                                         \                 /                              |
|        |                                          v               v                               |
|        |                            +----------------------------------------------------------+  |
|        +--------------------------> |  06. SHA-256 Hash-Chained Merkle Audit Ledger            |  |
|                                     |  - prevHash -> sha256(canonicalPayload) -> exportProof   |  |
|                                     +----------------------------------------------------------+  |
+---------------------------------------------------------------------------------------------------+
                                                   |
                     Only scrubbed <UNTRUSTED_CUSTOMER_DATA> placeholders cross wire
                                                   v
                              [ External LLM / Agent Endpoint (Zone B) ]
```

### HLD Component Diagram (Mermaid)

```mermaid
flowchart LR
  App["SMB Copilot / Agent fetch()"] --> Proxy["01. Fetch Wire Proxy"]
  Proxy --> Vault["02. AES-256-GCM PII Vault"]
  Vault --> Worker["03. WebGPU/WASM ONNX Worker"]
  Worker --> Policy["04. Policy Graph + Strict FSM"]
  Policy -->|Violation| Quarantine["05a. QUARANTINED (HTTP 403 + destroyVault)"]
  Policy -->|Compliant| Escrow["05b. HITL_ESCROW (HTTP 202)"]
  Escrow -->|Operator Approval| Decrypt["REHYDRATED_SENT (Local AES-GCM Decrypt)"]
  Quarantine --> Ledger["06. SHA-256 Merkle Ledger"]
  Decrypt --> Ledger
```

---

## 2. Low-Level Design (LLD)

### 2.1 Deterministic Finite State Machine (`src/engines/securityFsm.ts`)

`SecurityFsm` enforces strict transition invariants at runtime and throws `FsmInvariantError` on any out-of-order jump:

```mermaid
stateDiagram-v2
  [*] --> INGRESS: HTTP POST trapped
  INGRESS --> VAULT_SEALED: AES-256-GCM encrypts spans
  VAULT_SEALED --> NEURAL_SCORED: ONNX / Heuristic score computed
  NEURAL_SCORED --> POLICY_EVALUATED: Pack tools & discount evaluated
  POLICY_EVALUATED --> QUARANTINED: Score > 0.75 or Policy Breach
  POLICY_EVALUATED --> HITL_ESCROW: Compliant payload held
  HITL_ESCROW --> REHYDRATED_SENT: Operator approval & local decrypt
  QUARANTINED --> [*]
  REHYDRATED_SENT --> [*]
```

### 2.2 Non-Extractable Web Crypto AES-GCM Vault (`src/engines/piiVault.ts`)

1. **Key Provisioning:** `crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])`. Because `extractable === false`, key bytes cannot be exported via `crypto.subtle.exportKey`.
2. **Zero-Plaintext Storage:** `HybridPiiVault` merges deterministic Verhoeff (`NATIONAL_ID`), Indian regex (`GSTIN`, `PAN`, `PHONE`, `UPI`), and ONNX NER (`PERSON_NER`, `LOCATION_NER`) spans using character offsets (`[start, end]`) on the raw input. Each matched span is encrypted with a fresh 96-bit random IV (`crypto.getRandomValues(new Uint8Array(12))`). Memory stores only:
   - `encryptedEntries: Map<TokenId, { type, iv, ciphertext: ArrayBuffer }>`
   - `dedupDigests: Map<SHA256(type:value), TokenId>`
3. **Explicit Decryption & Key Wipe:**
   - `rehydrate(tokenizedText)` invokes `crypto.subtle.decrypt` solely after transitioning to `REHYDRATED_SENT`.
   - `destroyVault()` clears all ciphertext buffers, SHA-256 dedup digests, and zeroes `aesKey = null` immediately on quarantine or vault reset.

### 2.3 Adversarial Normalization (`src/engines/policyGraph.ts`)
- Strips invisible Unicode evasion characters (`\u200B-\u200F`, `\u202A-\u202E`, `\u2060`, `\uFEFF`, `\u00AD`) and normalizes via `NFKC`.
- Scans candidate Base64 chunks (`atob`), applying multilingual & OWASP LLM01 signatures to decoded payloads alongside the ONNX prompt-injection classifier (`> 0.75` threshold).

---

## 3. UI Architecture (`src/`)
- **`src/App.tsx`:** `52px` single-row header (`Security Observatory` | `Staff Desk` toggle, `WebGPU/WASM Shield Active` status pill, vertical switcher, `Live Policy Editor`, `</> SDK` modal, `Ledger (N)`), plus `500ms` auto-boot dispatch on load.
- **`src/observatory/CustomFirewallNode.tsx` & `PipelineCanvas.tsx`:** Custom `@xyflow/react` hardware-telemetry nodes with `1px` architectural borders, status LEDs, proportional execution latency bars, cryptographic badges (`AES-256-GCM`, `WASM`/`WEBGPU`, `FSM`, `SHA-256`), animated packet-flow edges, and clickable node inspection showing the full FSM transition trace.
- **`src/observatory/WireDiffInspector.tsx`:** Toggleable **Side-by-Side Wire Diff** (`Raw Untrusted` vs `Scrubbed Wire JSON`) + **Run Adversarial Fuzz Suite** testing live Base64, Unicode zero-width, Hinglish jailbreak, and excessive-agency payloads through `window.fetch`.
- **`src/workspace/OperatorCopilotCard.tsx`:** Full-height 2-pane `Staff Desk` WhatsApp/CRM inbox (`300px` customer list + `flex-1` chat surface with inline highlighted privacy shields and plain-English `Approve & Send` / `Blocked by VaaniShield` cards).
