# SentinelX Provisional API & Mock Contract (Frontend Proposal)

> **Status:** PROVISIONAL — Not implemented on the backend.
> **Owners:** Frontend & AI Explanation Module (proposer) · Backend / Scanner / Risk / Verification (Pradeepa — approval required before live integration).

No OpenAPI specification or `backend/` schema directory exists in the current workspace (`c:\Users\hruthik sk\Downloads\sentinelx (1)`). The current prototype backend in [server.ts](file:///c:/Users/hruthik%20sk/Downloads/sentinelx%20(1)/server.ts) and [src/types.ts](file:///c:/Users/hruthik%20sk/Downloads/sentinelx%20(1)/src/types.ts) uses an earlier AI Studio schema. Frontend contract types and a `fixture`-labelled adapter matching this provisional specification are defined in:

- [src/contract/types.ts](file:///c:/Users/hruthik%20sk/Downloads/sentinelx%20(1)/src/contract/types.ts)
- [src/contract/parsers.ts](file:///c:/Users/hruthik%20sk/Downloads/sentinelx%20(1)/src/contract/parsers.ts)
- [src/contract/fixtureAdapter.ts](file:///c:/Users/hruthik%20sk/Downloads/sentinelx%20(1)/src/contract/fixtureAdapter.ts)
- [src/contract/contract.test.ts](file:///c:/Users/hruthik%20sk/Downloads/sentinelx%20(1)/src/contract/contract.test.ts)

---

## 1. Provisional Routes (Proposed — Not Yet Implemented)

| Proposed Route | Purpose | Execution Mode (Needs Decision) |
|---|---|---|
| `POST /scans` | Trigger an authorized private-subnet scan | Sync (`200`/`201`) vs Async (`202` + poll `GET /scans/{id}`) |
| `GET /scans/{id}` | Retrieve scan status, planned/completed checks, limitations, and linked results | Read / Poll |
| `GET /devices` | List discovered devices in the provisional `Device` shape | Read |
| `GET /findings` | List findings filterable by `device_id`, `scan_id`, `status`, `type` | Read |
| `POST /findings/{id}/verify` | Trigger or record post-remediation verification for a finding | Sync vs Async (`202` + poll) |

---

## 2. Differences Between Current Prototype (`server.ts` / `src/types.ts`) and Provisional Contract

1. **Routes:**
   - Current prototype exposes `POST /api/scan`, `GET /api/devices`, `GET /api/findings/:deviceId`, `GET /api/history/:deviceId`, `POST /api/advise`, `POST /api/approve`, `GET /api/safety/spec`, `POST /api/validate-test`, `GET /api/mqtt/messages`, `POST /api/demo/reset` (without `/api/v1` or the proposed `/scans`, `/scans/{id}`, `/findings`, `/findings/{id}/verify`).
2. **Envelopes & Metadata:**
   - Current prototype returns raw objects (`{ configured_subnet, devices }`, `{ device, latest_scan, findings, cached_advice }`) with no `schema_version`, no `contract_status`, and no discriminated `data_source` (`fixture` | `live` | `historical`).
3. **Device Model (`DeviceRecord` vs `ProvisionalDevice`):**
   - `id` → `device_id`; `last_seen` → `observed_at`; `type` → `model` (split from `vendor`); `confidence` (`0..100`) → `identity_confidence` (scale TBD); `mac` becomes optional (`mac?: string | null`, local-only); adds `evidence_refs: string[]`.
4. **Observation Model:**
   - Current prototype has no standalone `Observation` model (`observation_id`, `device_id`, `check_id`, `observed_at`, `outcome`, `evidence_refs`); observations are flattened into `FindingRecord` with `kind: 'observation'`.
5. **Finding Model (`FindingRecord` vs `ProvisionalFinding`):**
   - `id` → `finding_id`; adds `check_id`; `kind` + CVE presence → `type: 'configuration' | 'applicable_cve' | 'observation'`; `severity` uses lowercase `'critical' | 'high' | 'medium' | 'low' | 'info'`; adds `confidence`, `evidence_refs`, `source_refs`, `remediation_id`; `resolved: boolean` → `status: 'open' | 'resolved' | 'inconclusive'`.
6. **Scan Model (`ScanRecord` vs `ProvisionalScan`):**
   - Current `ScanRecord` is per-device (`device_id`, `score`, `coverage` integer, `unknown_checks`), whereas provisional `Scan` is scan-level (`scan_id`, `timestamp`, `authorized_scope`, `scan_status`, `planned_checks`, `completed_checks`, `limitations`).
7. **Verification Model (`ApprovalResponse` vs `ProvisionalVerification`):**
   - Current `/api/approve` bundles MQTT execution + rescan into `ApprovalResponse` (`before_scan`, `after_scan`, `score_delta`). Provisional `Verification` separates `original_finding_id`, `before_scan_id`, `after_scan_id`, `same_device_confirmed`, `check_outcome`, `device_function_outcome`, `verdict` (`resolved` | `still_present` | `inconclusive`), and `evidence_refs`.

---

## 3. Interface Details Requiring Pradeepa's Approval Before Live Integration

1. **Collection & Single-Item Envelopes:** Confirm `{ schema_version, contract_status, data_source, generated_at, items, total_count, next_cursor }` vs `{ ..., data }`.
2. **Base Path & Auth:** Confirm `/api` vs `/api/v1` prefix and whether local-demo auth (API key / session header / localhost-only) is required.
3. **Sync vs Polling:** Confirm whether `POST /scans` and `POST /findings/{id}/verify` return synchronous completion or `202 Accepted` with polling against `GET /scans/{id}` (and verification status endpoint).
4. **Evidence, Remediation & Explanation Access:** Confirm whether `evidence_refs` and `remediation_id` are resolved via embedded lookup maps in `GET /scans/{id}` / `GET /findings` or dedicated endpoints (e.g., `GET /evidence`, `GET /remediations/{id}`, `POST /findings/{id}/explain`).
5. **Scale & Field Types:** Confirm whether `identity_confidence` and `confidence` use `0..1` floats or `0..100` integers, and whether `planned_checks` / `completed_checks` are `string[]` check IDs (as typed provisionally) or counts.
6. **Error Body & Timestamps:** Confirm `ProvisionalApiErrorBody` (`schema_version`, `timestamp`, `request_id`, `error: { code, message, retryable, details }`) and UTC ISO-8601 (`Z`) timestamps across all endpoints.
