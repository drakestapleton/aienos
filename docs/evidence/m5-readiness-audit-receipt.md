# Milestone 5 Receipt: Final Audit Gate & Physical J413 Bare-Metal Readiness Matrix

* **Date:** 2026-12-16
* **Scope Labels:** `OM3_AEGIS_PASS`, `QEMU_EL2_PASS`, `HOST_ORACLE_PASS`, `HOST_HVF_XNU_ENTRY_PASS`, `BLOCKED_HARDWARE` (physical J413 bare-metal MacBook boot unattempted)

## 1. End-to-End Scope Separation Matrix

| Track | Scope Label | Verified Evidence | Explicit Boundary |
| :--- | :--- | :--- | :--- |
| Static OM-3 verification (`19/19` units) | `OM3_AEGIS_PASS` | `OM3_AEGIS PASS mode=COLD_PROVED` + `omega-inspector scan --strict` (`CLEAN`, `rc=0`) across `src/el2/`, `src/macboard/`, `src/darwin/`. | `src/guest/guest.om` (645 KB) and `src/host/host.om` (466 KB) exceed `OM3_AEGIS`'s 256 KiB single-unit input cap and require sliced verification (recorded in `docs/PLATFORM-AND-VERIFICATION.md`). |
| Freestanding EL2 Stage-2 isolation (`8/8`) | `QEMU_EL2_PASS` | `noel2=114`, `el2tty=0`, `protect-L=0`, `protect-W/C/X=45`, `protect-O/U=46`. | Verified on QEMU 11.0.3 ARM64 TCG (`virtualization=on`), not physical EL2 silicon. |
| Freestanding EL2 full AienOS kernel (`el2kernel01`) | `QEMU_EL2_PASS` | LLM ready, Whisper Q8 speech ready, Kokoro Q8 personal voice ready, 4 droid contexts ready, Darwin Mach-O `dirname` + 32-case stream filter verified, two 800x600 frames (`exit=0`); 1-bit payload & header tamper controls fail closed (`exit=46`). | Uses local private `AIENRES1` pack (excluded from git); no live microphone or physical display driver tested here. |
| Freestanding EL2 converged virtual Mac board (`4/4`) | `QEMU_EL2_PASS` | `el2macboard` (`exit=0`: `VMAppleCfg` RO, PL011, `pl031-rtc`, `avp-rtc`, `avp-ctrr`, `vmapple-blk` `EFI PART` DMA, pause/resume, PSCI `VERSION`/`FEATURES`/`SYSTEM_OFF`), `el2macboard-ro-cfg` (`exit=45`, `FAR=0x400000`), `el2macboard-pvpanic` (`exit=48`), `el2macboard-bad-blk` (`exit=46`). | Verified with synthetic 4 KiB GPT fixture on QEMU EL2; running Apple `AVPBooter` directly under freestanding EL2 requires physical Apple Silicon EL2 or non-HVF GICv3/PAC support. |
| Apple formats & KernelCollection oracles | `HOST_ORACLE_PASS` | `decode` matches `vma2macosap` (60,824 B) & `j413ap` (315,444 B) byte for byte and rejects `bad-0.im4p` (`rc=70`); `devtree` matches `vma2macosap` and rejects swapped profile (`rc=74`); `kcindex` matches `otool` (219 vma2 / 353 mac14g) and rejects swapped profile (`rc=80`). | Verified against local Apple restore fixtures (excluded from git). |
| Apple `mBoot` -> live XNU entry (`macboard.raw`) | `HOST_HVF_XNU_ENTRY_PASS` | Cleared `iBoot Panic: 1205` (`syscfg-vmpv-data`), booted `mBoot` into XNU (`0x7602c480`, validated macOS 26 `boot_args` rev=3/ver=2, `XNU handoffs 1`), executed past `ACTLR_EL1` (`0x76030070`) into `0x76978000` (`status 0`); causal negative control `AIEN_NO_SYSCFG=1` reproduces pre-fix `PSCI_SYSTEM_RESET` (`0x84000009`, `status 79`). | Runs under macOS `Hypervisor.framework`; full macOS userspace/PCIe/GFX/WindowServer bring-up remains future work. |
| Physical MacBook J413 bare-metal boot & disk partition | `BLOCKED_HARDWARE` | Zero disk resizing performed (`/dev/disk0` APFS container untouched); zero UEFI/NVRAM writes performed. | Blocked on explicit owner physical hardware window and verified macOS backup. |

## 2. Repository Hygiene & Compliance
* **License:** Root `LICENSE` matches canonical `Apache-2.0 WITH LLVM-exception` (`c4cdd93ac70fe25b664c71dff5380032ad3d6b0b4474c43ad4d0edf7c7881fb2`) plus canonical `NOTICE`.
* **Privacy & Asset Isolation:** Zero VM disk images (`*.img`), Apple restore images (`*.im4p`), app bundles (`*.app`), or neural weights tracked in git (`git ls-files` audited clean).
* **Receipt Integrity:** All M1-M5 receipts and logs verified via `shasum -a 256 -c docs/evidence/SHA256SUMS.txt` from repository root and `receipt-lint-cli.js` (`0` errors, `0` warnings).
