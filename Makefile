# AienOS Pure-Omega Build & Verification Makefile
# All first-party code is Pure Seeded Omega (.om with om3/om2 headers).

OMC       ?= $(HOME)/.local/bin/omc
OMEGA_MV  ?= $(HOME)/workspace/omega-mv
INSPECTOR ?= omega-inspector
QEMU      ?= qemu-system-aarch64
TIMEOUT   ?= gtimeout
SPARK     ?= spark
AEGIS_BIN ?= ~/.local/bin/om3_aegis

EL2_MODS      := el2link supervisor el1client respack
CLI_MODS      := kcindex decode devtree envelope lfcopy literal
DARWIN_MODS   := darwin stream
BOARD_MODS    := macboard storage vcpu vmfiles vmrestore macpilot turns

.PHONY: all compilers verify-aegis test-lower-atomic build test-el2 test-el2-macboard clean

all: compilers verify-aegis build test-el2 test-el2-macboard

compilers: build/ng_aien3 build/ng_macos

build/ng_aien3: compiler/ng_aien3.om
	@mkdir -p build
	$(TIMEOUT) 60 $(OMC) < $< > $@
	chmod +x $@
	codesign -s - -f $@ 2>/dev/null

build/ng_macos: $(OMEGA_MV)/seed/ng/ng.units
	@mkdir -p build
	{ printf 'target a64macos\n'; while read -r _ p; do cat "$(OMEGA_MV)/$$p"; done < $<; } | $(TIMEOUT) 60 $(OMC) > $@
	chmod +x $@
	codesign -s - -f $@ 2>/dev/null

.PHONY: FORCE_AEGIS
FORCE_AEGIS:

define LOWER_SCAN
	@mkdir -p build/lowered build/logs
	@set -e; \
	tmp_om=""; tmp_aegis=""; tmp_scan=""; \
	cleanup() { \
		rc=$$?; \
		trap - EXIT INT TERM HUP; \
		if [ "$$rc" -ne 0 ] && [ -n "$$tmp_aegis" ] && [ -s "$$tmp_aegis" ]; then \
			cat "$$tmp_aegis" >&2; \
		fi; \
		rm -f $${tmp_om:+"$$tmp_om"} $${tmp_aegis:+"$$tmp_aegis"} $${tmp_scan:+"$$tmp_scan"}; \
		if [ "$$rc" -ne 0 ]; then \
			rm -f "build/lowered/$(1).om" "build/logs/$(1).aegis.txt" "build/logs/$(1).scan.json"; \
		fi; \
		exit "$$rc"; \
	}; \
	trap cleanup EXIT; trap 'exit 1' INT TERM HUP; \
	tmp_om="$$(mktemp "build/lowered/$(1).om.tmp.XXXXXX")"; \
	tmp_aegis="$$(mktemp "build/logs/$(1).aegis.txt.tmp.XXXXXX")"; \
	tmp_scan="$$(mktemp "build/logs/$(1).scan.json.tmp.XXXXXX")"; \
	ssh -o ConnectTimeout=8 $(SPARK) 'set -e; rdir=$$(mktemp -d /tmp/aienos-check.XXXXXX); mkdir "$$rdir/memo"; trap '\''rm -rf "$$rdir"'\'' EXIT; cat > "$$rdir/$(1).om3"; timeout 30 $(AEGIS_BIN) verify-om3 "$$rdir/$(1).om3" "$$rdir/memo" "$$rdir/$(1).lowered" > "$$rdir/$(1).verify" || { rc=$$?; cat "$$rdir/$(1).verify" >&2; exit $$rc; }; cat "$$rdir/$(1).verify" >&2; test -s "$$rdir/$(1).lowered"; cat "$$rdir/$(1).lowered"' < "$(2)" > "$$tmp_om" 2> "$$tmp_aegis"; \
	test -s "$$tmp_om"; \
	grep -q "OM3_AEGIS PASS" "$$tmp_aegis"; \
	$(INSPECTOR) scan --strict "$$tmp_om" > "$$tmp_scan"; \
	test -s "$$tmp_scan"; \
	mv -f "$$tmp_aegis" "build/logs/$(1).aegis.txt"; \
	mv -f "$$tmp_scan" "build/logs/$(1).scan.json"; \
	mv -f "$$tmp_om" "build/lowered/$(1).om"
endef

build/lowered/%.om: src/el2/%.om Makefile FORCE_AEGIS
	$(call LOWER_SCAN,$*,$<)

build/lowered/%.om: src/macboard/%.om Makefile FORCE_AEGIS
	$(call LOWER_SCAN,$*,$<)

build/lowered/%.om: src/darwin/%.om Makefile FORCE_AEGIS
	$(call LOWER_SCAN,$*,$<)

verify-aegis: $(addprefix build/lowered/,$(addsuffix .om,$(EL2_MODS) $(CLI_MODS) $(DARWIN_MODS) $(BOARD_MODS)))
	@echo "[PASS] All 19 OM-3 units passed OM3_AEGIS (COLD_PROVED) and omega-inspector scan --strict (CLEAN)."

test-lower-atomic:
	@set -e; \
	dir="$$(mktemp -d)"; trap 'rm -rf "$$dir"' EXIT; \
	cp Makefile "$$dir/"; mkdir -p "$$dir/src/el2"; cp src/el2/el1client.om "$$dir/src/el2/"; \
	cd "$$dir"; mkdir -p build/lowered build/logs; \
	check_clean() { \
		if [ -e build/lowered/el1client.om ]; then echo "[FAIL] final lowered path exists after failure"; exit 1; fi; \
		if [ -e build/logs/el1client.aegis.txt ] || [ -e build/logs/el1client.scan.json ]; then echo "[FAIL] final log path exists after failure"; exit 1; fi; \
		for f in build/lowered/el1client.om.tmp.* build/logs/el1client.aegis.txt.tmp.* build/logs/el1client.scan.json.tmp.*; do \
			if [ -e "$$f" ]; then echo "[FAIL] leftover temp file: $$f"; exit 1; fi; \
		done; \
	}; \
	if $(MAKE) --no-print-directory build/lowered/el1client.om SPARK=-V >/dev/null 2>&1; then echo "[FAIL] expected initial SPARK=-V failure"; exit 1; fi; \
	check_clean; \
	if $(MAKE) --no-print-directory build/lowered/el1client.om SPARK=-V >/dev/null 2>&1; then echo "[FAIL] expected retry SPARK=-V failure"; exit 1; fi; \
	check_clean; \
	printf 'stale\n' > build/lowered/el1client.om; \
	touch build/lowered/el1client.om; \
	if $(MAKE) --no-print-directory build/lowered/el1client.om SPARK=-V >/dev/null 2>&1; then echo "[FAIL] expected stale-output SPARK=-V failure"; exit 1; fi; \
	check_clean; \
	if $(MAKE) --no-print-directory build/lowered/el1client.om SPARK=-V >/dev/null 2>&1; then echo "[FAIL] expected post-stale retry SPARK=-V failure"; exit 1; fi; \
	check_clean; \
	if $(MAKE) --no-print-directory build/lowered/el1client.om SPARK=-oInvalidOption=1 >/dev/null 2>&1; then echo "[FAIL] expected ssh option failure"; exit 1; fi; \
	check_clean; \
	echo "[PASS] test-lower-atomic (atomic temp, failure cleanup, nonempty/verdict gate, stale-output purge, offline retry via SPARK=-V)"

build/el2link.bin: build/lowered/el2link.om
	{ printf 'target a64macos\n'; cat $<; } | $(TIMEOUT) 60 $(OMC) > $@
	chmod +x $@
	codesign -s - -f $@ 2>/dev/null

build/%.bin: build/lowered/%.om
	{ printf 'target a64macos\n'; cat $<; } | $(TIMEOUT) 60 $(OMC) > $@
	chmod +x $@
	codesign -s - -f $@ 2>/dev/null

build/supervisor.raw: build/lowered/supervisor.om build/ng_aien3
	{ printf 'om2 release\n'; tail -n +2 $<; } > build/supervisor.ng
	{ printf '@ng front-ir\n'; cat build/supervisor.ng; } | $(TIMEOUT) 60 ./build/ng_aien3 > build/supervisor.front
	{ printf '@ng opt\n'; cat build/supervisor.front; } | $(TIMEOUT) 60 ./build/ng_aien3 > build/supervisor.opt
	{ printf '@ng a64 aien3\n'; cat build/supervisor.opt; } | $(TIMEOUT) 60 ./build/ng_aien3 > $@

build/el1client.raw: build/lowered/el1client.om build/ng_aien3
	{ printf 'om2 release\n'; tail -n +2 $<; } > build/el1client.ng
	{ printf '@ng front-ir\n'; cat build/el1client.ng; } | $(TIMEOUT) 60 ./build/ng_aien3 > build/el1client.front
	{ printf '@ng opt\n'; cat build/el1client.front; } | $(TIMEOUT) 60 ./build/ng_aien3 > build/el1client.opt
	{ printf '@ng a64 aien3\n'; cat build/el1client.opt; } | $(TIMEOUT) 60 ./build/ng_aien3 > $@

build/macboard.raw: build/lowered/macboard.om build/ng_macos entitlements/hypervisor.plist
	{ printf 'target macos\nom2 release\n'; tail -n +2 $<; } > build/macboard.ng
	{ printf '@ng front-ir\n'; cat build/macboard.ng; } | $(TIMEOUT) 60 ./build/ng_macos > build/macboard.front
	{ printf '@ng opt\n'; cat build/macboard.front; } | $(TIMEOUT) 60 ./build/ng_macos > build/macboard.opt
	{ printf '@ng a64 macho\n'; cat build/macboard.opt; } | $(TIMEOUT) 60 ./build/ng_macos > $@
	chmod +x $@
	codesign -s - -f --entitlements entitlements/hypervisor.plist $@ 2>/dev/null

build/guest.raw: src/guest/guest.om build/ng_aien3
	{ printf 'om2 release\n'; grep -v '^@' $< | tail -n +2; } > build/guest.ng
	{ printf '@ng front-ir\n'; cat build/guest.ng; } | $(TIMEOUT) 60 ./build/ng_aien3 > build/guest.front
	{ printf '@ng opt\n'; cat build/guest.front; } | $(TIMEOUT) 60 ./build/ng_aien3 > build/guest.opt
	{ printf '@ng a64 aien3\n'; cat build/guest.opt; } | $(TIMEOUT) 60 ./build/ng_aien3 > $@

build: build/el2link.bin build/respack.bin build/supervisor.raw build/el1client.raw build/guest.raw build/macboard.raw $(addprefix build/,$(addsuffix .bin,$(CLI_MODS) $(DARWIN_MODS)))
	@echo "[PASS] Built EL2 linker, AIENRES1 packer, freestanding supervisor/el1client/guest units, macboard, and CLI verifiers."

test-el2: build/el2link.bin build/supervisor.raw build/el1client.raw
	@mkdir -p build/logs
	@set -e; \
	run_case() { \
		tag="$$1"; mode="$$2"; virt="$$3"; exp="$$4"; \
		(printf '%s' "$$mode"; cat build/supervisor.raw build/el1client.raw) | $(TIMEOUT) 10 ./build/el2link.bin > "build/$${tag}.bin"; \
		set +e; \
		$(TIMEOUT) -k 2 15 $(QEMU) -machine "virt,virtualization=$${virt},gic-version=3,secure=off" -cpu max -accel tcg -smp 1 -m 160M -nodefaults -no-reboot -display none -serial stdio -monitor none -nic none -semihosting-config enable=on,target=native -device "loader,file=build/$${tag}.bin,addr=0x40200000,cpu-num=0,force-raw=on" </dev/null > "build/logs/$${tag}.log" 2>&1; \
		rc=$$?; \
		set -e; \
		echo "exit=$$rc" >> "build/logs/$${tag}.log"; \
		if [ "$$rc" -ne "$$exp" ]; then echo "[FAIL] $$tag got exit=$$rc expected $$exp"; cat "build/logs/$${tag}.log"; exit 1; fi; \
		echo "[PASS] $$tag (mode=$$mode virt=$$virt exit=$$rc)"; \
	}; \
	run_case noel2 L off 114; \
	run_case el2tty M on 0; \
	run_case protect-L L on 0; \
	run_case protect-W W on 45; \
	run_case protect-C C on 45; \
	run_case protect-X X on 45; \
	run_case protect-O O on 46; \
	run_case protect-U U on 46

test-el2-macboard: build/el2link.bin build/respack.bin build/supervisor.raw build/el1client.raw
	@mkdir -p build/logs
	@set -e; \
	printf 'EFI PART' > build/vblk.tmp; \
	dd if=/dev/zero bs=1 count=4088 >> build/vblk.tmp 2>/dev/null; \
	u64le() { v="$$1"; for i in 0 1 2 3 4 5 6 7; do b=$$(( (v >> (i * 8)) & 255 )); printf "\\$$(printf '%03o' "$$b")"; done; }; \
	( u64le 92; u64le 4096; cat build/vblk.tmp ) | $(TIMEOUT) 15 ./build/respack.bin > build/m4-res.dat 2> build/m4-res.hdr; \
	cat build/m4-res.hdr build/m4-res.dat > build/m4-disk.img; \
	rm -f build/vblk.tmp build/m4-res.dat build/m4-res.hdr; \
	run_m4() { \
		tag="$$1"; mode="$$2"; exp="$$3"; \
		(printf '%s' "$$mode"; cat build/supervisor.raw build/el1client.raw) | $(TIMEOUT) 10 ./build/el2link.bin > "build/$${tag}.bin"; \
		set +e; \
		$(TIMEOUT) -k 2 15 $(QEMU) -machine virt,virtualization=on,gic-version=3,secure=off -cpu max -accel tcg -smp 1 -m 1024M -nodefaults -no-reboot -display none -serial stdio -monitor none -nic none -semihosting-config enable=on,target=native -device "loader,file=build/$${tag}.bin,addr=0x40200000,cpu-num=0,force-raw=on" -device "loader,file=build/m4-disk.img,addr=0x7a000000,force-raw=on" </dev/null > "build/logs/$${tag}.log" 2>&1; \
		rc=$$?; \
		set -e; \
		echo "exit=$$rc" >> "build/logs/$${tag}.log"; \
		if [ "$$rc" -ne "$$exp" ]; then echo "[FAIL] $$tag got exit=$$rc expected $$exp"; cat "build/logs/$${tag}.log"; exit 1; fi; \
		echo "[PASS] $$tag (mode=$$mode exit=$$rc)"; \
	}; \
	run_m4 el2macboard B 0; \
	run_m4 el2macboard-ro-cfg A 45; \
	run_m4 el2macboard-pvpanic P 48; \
	run_m4 el2macboard-bad-blk D 46

clean:
	rm -rf build
