# Architecture Benchmark — Batitong vs. Sibling Projects

Status: design note (read-only comparison). No runtime behavior is changed by this
document. Tujuan: mengambil pola arsitektur yang sudah terbukti di
`/home/makmur/xman` untuk membuat Batitong lebih kuat pada skala offensive
security, **tanpa** menurunkan efektivitas campaign atau membongkar PGRS
(`E1`–`E9`), total-mediation MCP boundary, raw evidence, dan redaction pipeline.

## 1. Ringkasan eksekutif

| Proyek | Domain | Yang paling berharga untuk Batitong |
|---|---|---|
| **Batitong** | Autonomous offensive security (PGRS, OpenCode + MCP) | Kontrol deterministik `E1`–`E9`, evidence gate, coverage oracle, MoA oracle, redaction/egress plane, Mission Control. Ini adalah **target** yang harus dipertahankan. |
| **NetScan** | Internet-wide observation (coordinator/worker) | Kontrak invarian, snapshot immutable + checksum, **lease + fencing generation**, **event_id idempoten**, proyeksi state per `target_key`, rate limiter agregat, level verifikasi, test deterministik. |
| **Cairn** | Agent task-graph / blackboard untuk security project | **Facts + Intents + Hints** sebagai state eksplisit, **dispatcher sebagai satu-satunya penulis protokol**, tipe task `bootstrap/reason/explore`, **two-phase timeout + conclude**, prompt-as-files + prompt group, driver abstraction, quota konkurensi per worker/project. |
| **ARTEX** | Autonomous pentest (Go + Next.js) — peer terdekat | **Scheduler + trigger watermark**, **guard/intercept allow-deny-ask + approval UI**, traffic recording (MITM), evidence/report, tool catalog per agent, asset graph + ScopeSentry sync. |
| **minimind** | Training LLM kecil dari nol | Hanya relevan sebagai lab evaluasi/fine-tune model lokal. Bukan dependensi runtime. |
| **zvec** | Vector database (Alibaba) | Retrieval memory untuk lessons/findings/skills **setelah** volume JSON menjadi bottleneck. Belum perlu sekarang. |

Kesimpulan: Batitong sudah paling matang pada **trust/evidence/egress**. Gap
utamanya ada pada **durable work management** (lease, idempotensi, replay),
**scheduling/triggering**, **kuota konkurensi provider**, dan **human approval**
— semuanya bisa diadopsi secara aditif dari NetScan, Cairn, dan ARTEX.

## 2. Perbandingan per dimensi

| Dimensi | Batitong | NetScan | Cairn | ARTEX |
|---|---|---|---|---|
| Control plane | MCP total mediation (`mcp/src/server.py`), 43 tool | Coordinator + worker, kontrak Python | Dispatcher sebagai satu-satunya penulis API | Go server + agent core + hook |
| Model task | Campaign → orchestrator → specialist (prompt-driven) | Task discovery/verification berblok | `bootstrap` / `reason` / `explore` | Task → conversation → tool call |
| Concurrency | Single-live campaign + watchdog; rotasi model | Worker pool + lease per blok | Global `max_workers`, `max_running_projects`, `max_project_workers` | Per-agent FIFO trigger queue; agent berbeda paralel |
| Durable state | JSON per campaign (`mcp/data`, 0700/0600) | SQLite: task/attempt/event, snapshot, lease audit | Server graph (facts/intents/hints) + DB | DB (Postgres/SQLite) |
| Idempotensi / replay | Sebagian (dedupe finding), belum event-sourced | **`event_id` PK, batch idempoten, redelivery aman** | Commit lewat dispatcher, generation/lease | Watermark trigger agar restart tidak double-fire |
| Lease / fencing | Tidak ada di kode | **Lease + `lease_generation`, commit generation lama ditolak** | Lease `project.reason` (maks 1) | Queue per agent |
| Safety / approval | Evidence gate, coverage gate, mode ceiling, MoA | Pemisahan sensor-health vs target-offline | Batas `max_intents`, timeout per task | **Guard PreToolUse/PostToolUse + intercept allow/deny/ask + pending approval** |
| Evidence | Raw request/response, artifacts, laporan, redaction | Level `protocol_identified` vs `application_confirmed` | Fact sebagai kesimpulan tervalidasi | Traffic recorder, evidence/report module |
| Egress / proxy | **Paling kuat**: Zen broker, pool v2, canary L1–L3, sticky, 429 taxonomy, redaction gateway | Rate limit agregat + kuota /24 | Tidak fokus | Proxy MITM untuk capture |
| Observability | 51 endpoint, SSE, health, metrics/feedback debt, launch log | Evaluasi precision/recall + invariant check | State-change-first log | Dashboard, activity, log sink |
| UI | React Mission Control | CLI/report | CLI + config | Next.js (dashboard, graph, intercept, traffic) |
| Test | Vitest + node test + script validasi; **tanpa suite pytest inti** | **Test deterministik + e2e lab + recovery** | Banyak test kontrak/scheduler/db | Go unit test tersebar |

## 3. Kekuatan Batitong yang tidak boleh dikorbankan

1. **Proof-gated lifecycle** (`suspected ≺ confirmed ≺ exploited ≺ post_exploited ≺ cleaned_up`)
   dengan 11 aturan monoton. Ini pembeda utama; proyek lain tidak punya.
2. **Coverage oracle** yang menolak finalisasi selama gap terbuka.
3. **MoA oracle tool-free** untuk adjudikasi keputusan borderline.
4. **Redaction dua arah**: provider hanya melihat token `__BTNG_SEC_*__`, storage
   menyimpan bukti mentah, MCP melakukan detokenisasi di boundary tool.
5. **Plane A egress** (canary L1–L3, quarantine, sticky, klasifikasi 429,
   account cooldown). Jangan diganti dengan model proxy sederhana ala proyek lain.
6. **Total mediation**: agent tidak punya shell/filesystem langsung.

Prinsip adopsi: **additive, di belakang feature flag, dual-write, JSON tetap
menjadi read model untuk UI.**

## 4. Rekomendasi adopsi (prioritas)

> **Phase 0/1 implemented:** the durable scheduler + launch admission/quota
> governor is now specified in [campaign-runtime.md](campaign-runtime.md) and
> implemented in `mcp/api/campaign_runtime.py`. It is additive, feature-gated,
> and defaults to no behavior change. The rest of this section is the longer
> roadmap (Phase 2+).

### P0 — skala & reliabilitas (dampak terbesar)

**P0.1 Durable work ledger dengan lease + fencing (dari NetScan).**
Tambahkan modul baru `mcp/api/work_ledger.py` (SQLite WAL di
`mcp/data/ledger.db`, mode 0600) yang memodelkan `task → attempt → event`.
Setiap unit kerja (dispatch specialist, retest, artefak, push finding, generate
report) mendapat `work_id`; claim memakai lease dan `generation`; commit dari
lease kedaluwarsa **ditolak**. Ini memungkinkan retry, resume setelah restart,
dan beberapa worker tanpa saling menimpa.

**P0.2 Scheduler + trigger watermark (dari ARTEX). — Phase 1 implemented.**
Ganti model "launch sekali jalan" dengan scheduler durable: trigger `interval`,
`new_finding`, `goal_met`, `task_timeout`, `canary_failed`, `retest_due`.
Simpan watermark per trigger agar restart tidak double-fire. Queue FIFO per
campaign; campaign berbeda boleh paralel dengan cap global. Ini yang membuat
engagement terus hidup (retest, eksploitasi lanjutan) tanpa operator menekan
Launch berulang. Phase 1 mengimplementasikan retest/continue job durable +
watermark; trigger `new_finding`/`goal_met` menunggu event bus Phase 2.

**P0.3 Kuota konkurensi per provider/model (dari Cairn). — Phase 1 launch-level.**
Admission per `provider/model` + cap global, di depan account cooldown yang
sudah ada. Saat kuota Zen habis, pekerjaan **mengantre**, bukan gagal beruntun.
Ini langsung menjawab masalah `account-level quota exhausted` dan mencegah N
campaign terjadwal menghabiskan akun yang sama. Phase 1 menaruh governor di
launch admission; semaphore per-request di dalam forwarder (SSE permit) ditunda
ke Phase 2 karena risiko head-of-line blocking — lihat
[campaign-runtime.md](campaign-runtime.md) §9.

**P0.4 Event log idempoten untuk finding/evidence (dari NetScan).**
Tulis event append-only (`event_id` unik) lalu proyeksikan ke JSON campaign
seperti sekarang. Redelivery/retry menjadi no-op. Pertahankan `E1` sebagai
proyeksi monoton; event layer hanya transport, bukan sumber kebenaran baru.

### P1 — orchestration & governance

**P1.1 Facts / Intents / Hints blackboard (dari Cairn). — Phase 2A implemented; 2B optional.**
Jadikan state campaign eksplisit: `fact` (observed, tervalidasi), `intent`
(pekerjaan yang bisa di-claim), `hint` (petunjuk manusia/planner). MCP server
tetap **satu-satunya penulis**; orchestrator membaca snapshot dan mengusulkan
intent; specialist me-claim intent dengan lease. Efek: tidak ada dispatch
duplikat, resume bersih, dan planner tidak perlu menebak dari transkrip.
Implementasi: [blackboard.md](blackboard.md) + `mcp/api/blackboard.py`.
The OpenCode `task` dispatch gate (`conf/blackboard-gate.ts`, managed lease
validation + one-live-task marker + audit) is implemented and unit-tested but
**not mounted**: OpenCode 1.18.35 hangs its config/model commands when any
external plugin is present. Enforcement today is lease/dedupe at the MCP tool
layer plus the bounded orchestrator/harness prompt; hard `task` gating waits for
a compatible OpenCode plugin loader.

**P1.2 Intercept & approval `allow/deny/ask` (dari ARTEX).**
Aturan disimpan di DB, dievaluasi pada PreToolUse; `ask` membuat pending
approval di UI dengan timeout. Petakan ke `MODE` ceiling yang sudah ada
(pentest/bugbounty/redteam) sehingga langkah destruktif/eksfiltrasi/cleanup
mendapat persetujuan eksplisit. Sertakan audit log per tool call.

**P1.3 Traffic/evidence recorder (dari ARTEX).**
Rekam request/response mentah per finding (di luar proxy log), kaitkan
`finding_id` + `work_id`, simpan di `mcp/data/artifacts` (0600). Memperkuat
`E1` dan membuat laporan bisa direproduksi.

**P1.4 Tool catalog per agent di boundary (dari ARTEX).**
Selain prompt, tegakkan kemampuan tool per agent/skill di MCP (allowlist).
Defense-in-depth: prompt bisa dibujuk, boundary tidak.

### P2 — skala data & ekosistem

**P2.1 Asset graph + sinkronisasi scope (dari ARTEX/ScopeSentry).**
Batitong sudah punya typed attack graph; tambahkan impor asset/scope eksternal
dan coverage map agar campaign besar tidak kehilangan aset.

**P2.2 Vector memory (zvec) untuk lessons/findings/skills.**
Baru relevan saat jumlah lesson/finding membuat pencarian JSON lambat. Mulai
dengan embedding lokal; jangan jadikan dependensi wajib.

**P2.3 minimind sebagai lab evaluasi model lokal.**
Dipakai untuk benchmark/fine-tune model kecil offline, bukan di jalur runtime
campaign.

## 5. Yang **tidak** perlu diadopsi

- **Rewrite ke Go/Postgres** ala ARTEX. Batitong single-node; SQLite WAL +
  single-writer MCP server cukup dan jauh lebih murah.
- **Model coordinator/worker internet-wide** ala NetScan. Masalahnya berbeda
  (observasi massal vs exploitasi bertarget).
- **Free/public proxy pool sebagai produksi.** Sudah terbukti `canary_pass=0`;
  kontrol kuota (P0.3) dan proxy dedicated adalah jawabannya, bukan pool gratis.
- **Vector DB sejak awal.** Tambahkan hanya setelah ada bukti bottleneck.

## 6. Urutan implementasi & guardrail

1. **P0.3** (semaphore kuota) — perubahan kecil, dampak langsung pada campaign
   yang sedang berjalan.
2. **P0.1** (work ledger) — fondasi untuk P0.2/P0.4/P1.1.
3. **P0.4** (event idempoten) — dual-write, JSON tetap untuk UI.
4. **P0.2** (scheduler/trigger) — setelah ledger siap.
5. **P1.1 → P1.2 → P1.3 → P1.4**, lalu P2.

Guardrail non-regresi:

- Feature flag (`BATITONG_LEDGER`, `BATITONG_SCHEDULER`, `BATITONG_INTERCEPT`);
  default aman, bisa dimatikan.
- Semua penulisan state tetap lewat MCP server; agent tidak pernah menulis DB.
- Raw evidence hanya di storage 0700/0600; data yang menuju provider tetap
  melalui redactor + detokenisasi di boundary tool.
- Lifecycle baru wajib memproyeksikan ke stage `E1` yang sudah ada.
- Tambahkan invariant test bergaya NetScan: stale lease ditolak, `event_id`
  duplikat no-op, `no_response != offline`, redaction round-trip, antrean kuota
  tidak melebihi cap.
- Jangan menyentuh kontrak tool yang sudah dipakai campaign aktif tanpa
  kompatibilitas mundur.

## 7. Pemetaan ke jenis skala

| Kebutuhan skala | Rekomendasi |
|---|---|
| Banyak campaign/target bersamaan | P0.1 ledger, P0.2 scheduler, cap global |
| Kill chain lebih dalam / retest otomatis | P0.2 trigger, P1.1 intent, P1.3 evidence |
| Ketahanan terhadap kuota/limit provider | P0.3 semaphore, account cooldown yang sudah ada |
| Audit & kontrol operator | P1.2 intercept/approval, audit log |
| Data besar (finding/lesson) | P2.1 asset graph, P2.2 vector memory |
