# Milestone 3 Receipt: `macboard` Pre-XNU `PSCI_SYSTEM_RESET` Root Cause & Live XNU Entry

* **Date:** 2026-12-16
* **Scope Labels:** `OM3_AEGIS_PASS`, `HOST_HVF_XNU_ENTRY_PASS` (`BLOCKED_HARDWARE` for physical Apple Silicon J413 bare-metal boot; full macOS userspace/WindowServer bring-up remains future work)

## 1. Root Cause Isolated
Tracing the EL0 stack pointer (`SP_EL0 = 0xfffffc00002aade0`) through 42-bit 16 KiB `TTBR1_EL1` (`TCR_EL1 = 0x001800616556a516`) at `PSCI_SYSTEM_RESET` (`0x84000009`) extracted the live `mBoot-18000.161.10` panic buffer at `0x701212cc`:
* `iBoot Panic: : b52410ccdddf740:1205` inside `UpdateDeviceTree` (`0x7008575c` -> `0x70085c30`).
* Both `syscfg-v2-data` and `syscfg-vmpv-data` at `0x70121238` were zero because `VMAppleCfg` (`0x400000`) had zeroed `mac_en0..mac_bt0` (`0x40..0x58`) and `unk9` (`0x3e0`), preventing `synth_syscfg` from synthesizing `syscfg-vmpv-data`.
* Clearing `iBoot Panic: 1205` immediately revealed `avp-rtc` (`0x30240000`) and `avp-ctrr` (`0x30260000`), followed by XNU entry at `0x7602c480` with macOS 26 `boot_args` (`Revision=3`, `Version=2`) and XNU’s first `EC=0x18` trapped system register write (`MSR ACTLR_EL1, XZR`, `ESR=0x622807e0`) at `0x76030070`.

## 2. Changes in `src/macboard/macboard.om`
* Populated `VMAppleCfg` (`0x400000`) MAC addresses (`0x40, 0x48, 0x50, 0x58`) and `unk9` (`0x3e0`), gated by `AIEN_NO_SYSCFG=1` for causal negative-control reproduction.
* Implemented `avp-rtc` (`0x30240000`), `avp-ctrr` (`0x30260000`), `pl031-rtc` (`0x20050000`), and `pl061-buttons` (`0x20060000`) in `av_other`.
* Implemented `EC=0x18` (`MSR/MRS`) system-register trap handling (`av_sysreg_trap`) and updated `av_bootargs` to validate macOS 26 `Revision=3, Version=2` `boot_args`.
* Passed `OM3_AEGIS` (`COLD_PROVED`) and `omega-inspector scan --strict` (`CLEAN`, `rc=0`).

## 3. Verification Matrix (`HOST_HVF_XNU_ENTRY_PASS`)
Run on local Apple Silicon M2 host with signed `build/macboard.raw` (`com.apple.security.hypervisor`) against read-only pre-setup `MacDisk.img` + volatile-RAM `Auxiliary`:

| Case | Env / Mode | Expected RC | Observed RC | Control Type | Log |
| :--- | :--- | :---: | :---: | :--- | :--- |
| `m3-xnu-handoff` | `AIEN_XNU_HANDOFF_GATE=1 AIEN_TRACE_HANDOFF=1` | `0` | `0` | Positive: `VMA2` header matched (`0x73418000` -> entry `0x7602c480`), `boot_args` validated (`rev=3, ver=2, physBase=0x70a04000, top=0x77f34000, dt=0x8c000`), `XNU handoffs 1`, passed `ACTLR_EL1` (`0x76030070`) into `0x76978000` | `docs/evidence/m3/m3-xnu-handoff.log` |
| `m3-no-syscfg-neg` | `AIEN_NO_SYSCFG=1` | `79` | `79` | Causal Negative: reproduces pre-fix `PSCI_SYSTEM_RESET` (`0x84000009`) with `XNU handoffs 0` | `docs/evidence/m3/m3-no-syscfg-neg.log` |
| `m3-memtest` | `AIEN_MEMORY_TEST=1` | `0` | `0` | Regression: disjoint low/high 4 GiB backing frames verified | `docs/evidence/m3/m3-memtest.log` |
| `m3-dmatest` | `AIEN_LARGE_READ_TEST=1` | `0` | `0` | Regression: 21 MiB kernel DMA transfer validated across RAM blocks | `docs/evidence/m3/m3-dmatest.log` |
| `m3-copytest` | `AIEN_COPY_TEST=1` | `0` | `0` | Regression: volatile auxiliary + out-of-bounds/code-page DMA rejections verified | `docs/evidence/m3/m3-copytest.log` |
