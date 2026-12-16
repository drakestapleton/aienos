# Milestone 2 Receipt: Freestanding EL2 `AIENRES1` Resource Closure (`el2kernel01`)

* **Date:** 2026-12-16
* **Scope Labels:** `OM3_AEGIS_PASS`, `QEMU_EL2_PASS` (`BLOCKED_HARDWARE` for physical Apple Silicon J413 bare-metal boot)

## 1. Architecture Added (100% Pure Seeded Omega)
* `src/el2/respack.om`: Streaming Pure OM-3 `AIENRES1` packer (1 MiB constant buffer, 4096-byte slot alignment, 65,536-byte header + per-1 MiB FNV-1a block integrity table). Passes `OM3_AEGIS` (`COLD_PROVED`) and `omega-inspector scan --strict` (`CLEAN`, `rc=0`).
* `src/el2/el2link.om`: Added three EL2-private monitor ports (`RESREAD0` op `112`, `RESCOPY0` op `113` with alignment + writable Stage-2 RAM bounds checks, `RESCHK0` op `114` native ARM64 FNV-1a block verifier) backed by EL2-private physical RAM `RES0 = 0x7a000000` (unmapped in EL1 Stage-2 tables).
* `src/el2/supervisor.om`: Added fail-closed `AIENRES1` header validation, per-1 MiB block verification cache (`blk_ok`), and bounded `res_serve` dispatch for guest fds `30, 31, 32, 40, 41, 42, 43, 90, 91`.

## 2. Verification Matrix (`QEMU_EL2_PASS`)
QEMU 11.0.3 (`qemu-system-aarch64 -machine virt,virtualization=on,gic-version=3,secure=off -cpu max -accel tcg -m 1600M`):

| Case | Description | Expected RC | Observed RC | Control Type | Log |
| :--- | :--- | :---: | :---: | :--- | :--- |
| `el2kernel01` | Full AienOS guest (`guest.raw` + `Canvas.PAK`) with 138,358,784-byte `AIENRES1` pack (`vocab.json`, `merges.txt`, `QWEN.Q4` header, `WHISPER.Q8`, `KOKORO.Q8`, `english.omp`, `personal.omv`, `/usr/bin/dirname`, `stream.bin`) | `0` | `0` | Positive: LLM ready, speech recognition ready, personal voice ready, 4 droid contexts ready, Darwin `dirname` + 32-case stream filter verified in guest, two 800x600 frames delivered to EL2 | `docs/evidence/m2/el2kernel01.log` |
| `el2kernel01-tamper-payload` | 1-bit flip at payload offset `0x10100` (`vocab.json`) | `46` | `46` | Negative: `Resource integrity violation rejected.` before copy to EL1 | `docs/evidence/m2/el2kernel01-tamper-payload.log` |
| `el2kernel01-tamper-header` | 1-bit flip at header offset `40` (slot table) | `46` | `46` | Negative: `Resource integrity violation rejected.` before copy to EL1 | `docs/evidence/m2/el2kernel01-tamper-header.log` |
| `el2kernel01-no-respack` | Boot `el2kernel01.bin` without `respack.img` attached | `0` | `0` | Baseline contrast: logs `Vocabulary unavailable`, `Speech is unavailable`, `Darwin image read unavailable.` | `docs/evidence/m2/el2kernel01-no-respack.log` |
| `test-el2` regression suite | All 8 prior M1 EL2 isolation controls (`noel2`, `el2tty`, `protect-L/W/C/X/O/U`) | exact | exact | Regression pass | `make test-el2` |
