# Milestone 1 Receipt: Pure-Omega AienOS Consolidation (`MacPlatform-08`)

* **Date:** 2026-12-16
* **Scope Labels:** `OM3_AEGIS_PASS`, `QEMU_EL2_PASS`, `HOST_ORACLE_PASS` (`BLOCKED_HARDWARE` for physical Apple Silicon J413 bare-metal boot)
* **Verification Commands:**
  ```sh
  make clean && make all
  shasum -a 256 -c docs/evidence/SHA256SUMS.txt
  ```

## 1. Static & Region Verification (`OM3_AEGIS_PASS`)
All 18 standalone OM-3 modules under `src/el2/`, `src/macboard/`, and `src/darwin/` passed:
* `OM3_AEGIS PASS mode=COLD_PROVED` (Spark `om3_aegis` built from pinned `omega-mv/seed/helix/strand5_aegis/om3_aegis.om`)
* `omega-inspector scan --strict` (`"verdict":"CLEAN"`, `rc=0`)

## 2. Freestanding EL2 Hypervisor QEMU Matrix (`QEMU_EL2_PASS`)
QEMU 11.0.3 (`qemu-system-aarch64 -machine virt,gic-version=3,secure=off -cpu max -accel tcg -m 160M`):

| Case | Mode | Virtualization | Expected RC | Observed RC | Control Type | Log |
| :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| `noel2` | `L` | `off` | `114` | `114` | Negative (refuses start without EL2) | `docs/evidence/m1/noel2.log` |
| `el2tty` | `M` | `on` | `0` | `0` | Positive (virtual PL011 TX + empty FIFO) | `docs/evidence/m1/el2tty.log` |
| `protect-L` | `L` | `on` | `0` | `0` | Positive (EL1 entry, 3 cursor events to EL2, clean return) | `docs/evidence/m1/protect-L.log` |
| `protect-W` | `W` | `on` | `45` | `45` | Negative (Stage-2 trap on monitor write) | `docs/evidence/m1/protect-W.log` |
| `protect-C` | `C` | `on` | `45` | `45` | Negative (Stage-2 trap on guest code write) | `docs/evidence/m1/protect-C.log` |
| `protect-X` | `X` | `on` | `45` | `45` | Negative (Stage-2 trap on data-page execute) | `docs/evidence/m1/protect-X.log` |
| `protect-O` | `O` | `on` | `46` | `46` | Negative (out-of-bounds guest transfer rejected) | `docs/evidence/m1/protect-O.log` |
| `protect-U` | `U` | `on` | `46` | `46` | Negative (monitor-base guest transfer rejected) | `docs/evidence/m1/protect-U.log` |

## 3. Apple Format & Kernel Collection Oracle Parity (`HOST_ORACLE_PASS`)
Run on local Apple Silicon host against private local fixtures (not committed):
* `decode.bin` (`X` + `vma2macosap.im4p`): exact 60,824-byte match to Apple oracle; `j413ap.im4p`: exact 315,444-byte match; negative control `bad-0.im4p` rejected (`rc=70`).
* `devtree.bin` (`V` + `vma2macosap.oracle`): exact TSV match; negative control swapped profile (`J`) rejected (`rc=74`).
* `kcindex.bin` (`V` + `kernel.vma2.native` = 219 entries, `J` + `kernel.mac14g.native` = 353 entries): exact match to Apple `otool`; negative control swapped profile (`J` on `vma2`) rejected (`rc=80`).
* `macboard.raw`: compiled via `@ng a64 macho` (`100,896` bytes) and signed with `entitlements/hypervisor.plist`.

## 4. Open Items (Milestones 2-5)
* `el2kernel01` resource closure (vocabulary, speech, Darwin test image) under freestanding EL2 (M2).
* Root-cause isolation and fix for pre-XNU `PSCI_SYSTEM_RESET` (`0x84000009`) in `macboard` (M3).
* Convergence of virtual Mac board services under freestanding EL2 (M4).
* Physical MacBook J413 bare-metal boot remains `BLOCKED_HARDWARE` (unattempted).
