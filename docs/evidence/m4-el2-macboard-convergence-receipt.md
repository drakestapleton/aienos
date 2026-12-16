# Milestone 4 Receipt: Virtual Mac Board Convergence Under Freestanding EL2

* **Date:** 2026-12-16
* **Scope Labels:** `OM3_AEGIS_PASS`, `QEMU_EL2_PASS` (`BLOCKED_HARDWARE` for physical Apple Silicon J413 bare-metal boot)

## 1. Architecture Converged Under Freestanding EL2 (Zero macOS Host APIs)
* **`src/el2/el2link.om`:**
  * Maps `VMAppleCfg` (`0x00400000`, 16 KiB) with Stage-2 Read-Only + Execute-Never permissions (`0x004000000000077f`) via leaf table `CFGTBL = 0x10000` -> `CFG0 = 0x14000`, populated with version=2, ECID, 4 GiB RAM, MAC addresses (`0x40..0x58`), `"VirtualMac2,1"`, and `"Apple M2 (Virtual)"`.
  * Extends `RESCOPY0` (`op 113`) to serve bounded EL2-private `AIENRES1` block DMA into writable EL1 RAM for board modes (`B`, `A`, `P`, `D`).
* **`src/el2/supervisor.om`:**
  * Unified `vboard_mmio` handling PL011 UART (`0x20010000`), `pl031-rtc` (`0x20050000`), `pvpanic` (`0x20070000`, fail-closed `exit=48`), `avp-rtc` (`0x30240000`), `avp-ctrr` (`0x30260000`), `vmapple-blk` (`0x30000000` + `0x30000408` 48-byte command descriptor DMA backed by `AIENRES1` `fd 92` with per-block FNV-1a verification), and `EC=0x18` trapped system register (`MSR/MRS`) RAZ/WI handling.
  * Added native ARM PSCI `HVC #0` (`esr = 0x5a000000`: `PSCI_VERSION`, `PSCI_FEATURES`, `PSCI_SYSTEM_OFF`, `PSCI_SYSTEM_RESET`) and EL2 pause/resume lifecycle transition (`op 352`, `RUNNING -> PAUSED -> RUNNING`).
* Both `el2link.om` and `supervisor.om` pass `OM3_AEGIS` (`COLD_PROVED`) and `omega-inspector scan --strict` (`CLEAN`, `rc=0`).

## 2. Verification Matrix (`QEMU_EL2_PASS`)
QEMU 11.0.3 (`qemu-system-aarch64 -machine virt,virtualization=on,gic-version=3,secure=off -cpu max -accel tcg -m 1024M`):

| Case | Mode | Expected RC | Observed RC | Control Type | Log |
| :--- | :---: | :---: | :---: | :--- | :--- |
| `el2macboard` | `B` | `0` | `0` | Positive: `VMAppleCfg` RO read, PL011 TX/FR, `pl031-rtc`, `avp-rtc`, `avp-ctrr` readback, `vmapple-blk` sector-0 `EFI PART` DMA, EL2 pause/resume, PSCI `VERSION`/`FEATURES`/`SYSTEM_OFF` | `docs/evidence/m4/el2macboard.log` |
| `el2macboard-ro-cfg` | `A` | `45` | `45` | Negative: write to Stage-2 RO `VMAppleCfg` (`0x00400000`) trapped (`FAR=0x00400000`) | `docs/evidence/m4/el2macboard-ro-cfg.log` |
| `el2macboard-pvpanic` | `P` | `48` | `48` | Negative: guest write `1` to `pvpanic` (`0x20070000`) caught fail-closed (`Guest panic reported on pvpanic.`) | `docs/evidence/m4/el2macboard-pvpanic.log` |
| `el2macboard-bad-blk` | `D` | `46` | `46` | Negative: `vmapple-blk` DMA targeting RO guest code (`0x70000000`) rejected (`Invalid guest transfer rejected.`) | `docs/evidence/m4/el2macboard-bad-blk.log` |
| `test-el2` regression | M1 8 cases | exact | exact | All 8 prior M1 isolation controls pass (`noel2=114`, `el2tty=0`, `protect-L=0`, `protect-W/C/X=45`, `protect-O/U=46`) | `make test-el2` |
