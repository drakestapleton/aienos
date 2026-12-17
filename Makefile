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

build/guest.raw build/guidance.raw: build/%.raw: build/checked/%.om build/ng_aien3
	{ printf 'om2 release\n'; tail -n +2 $<; } > build/$*.ng
	{ printf '@ng front-ir\n'; cat build/$*.ng; } | $(TIMEOUT) 60 ./build/ng_aien3 > build/$*.front
	{ printf '@ng opt\n'; cat build/$*.front; } | $(TIMEOUT) 60 ./build/ng_aien3 > build/$*.opt
	{ printf '@ng a64 aien3\n'; cat build/$*.opt; } | $(TIMEOUT) 60 ./build/ng_aien3 > $@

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

# Aegis accepts 256 KiB, Inspector indexes at most 256 functions.
# Only an exact reconstruction of the original program reaches NG.
build/check_parts build/boot_resources: build/%: tools/%.om
	@mkdir -p build
	$(INSPECTOR) scan --strict $<
	{ printf 'target a64macos\n'; cat $<; } | $(TIMEOUT) 30 $(OMC) > $@.tmp
	chmod +x $@.tmp && codesign -s - -f $@.tmp && mv $@.tmp $@

build/lowered/%.om: build/parts/%.om3 Makefile FORCE_AEGIS
	$(call LOWER_SCAN,$*,$<)

VOICE_UNITS := src/host/voice.om src/host/voice_icons.om src/host/voice_scene.om src/host/voice_commands.om
VOICE_UNITS += src/host/voice_target.om src/host/voice_edits.om
VOICE_UNITS += src/host/voice_actions.om src/host/voice_speech.om
VOICE_UNITS += src/host/voice_answers.om
VOICE_UNITS += src/host/voice_cursors.om
VOICE_UNITS += src/host/voice_calculator.om
COMMAND_UNITS := src/control/engine.om src/control/desktop.om
build/assembled/host.om: extra_units = $(VOICE_UNITS)
build/assembled/host.om: src/host/host.om $(VOICE_UNITS)
build/assembled/guest.om: src/guest/guest.om
build/assembled/host.om build/assembled/guest.om: build/assembled/%.om: $(COMMAND_UNITS) Makefile
	@mkdir -p build/assembled
	@set -e; test "$$(head -1 src/$*/$*.om)" = om3; test "$$(head -1 src/control/engine.om)" = om2; \
	printf 'om3\n' > $@.tmp; for unit in $(COMMAND_UNITS); do test "$$(head -1 $$unit)" = om2; sed '1d; /^fn /,$$d' $$unit >> $@.tmp; done; \
	for unit in $(extra_units); do sed '/^fn /,$$d' $$unit >> $@.tmp; done; \
	tail -n +2 src/$*/$*.om >> $@.tmp; for unit in $(COMMAND_UNITS); do sed -n '/^fn /,$$p' $$unit >> $@.tmp; done; \
	for unit in $(extra_units); do sed -n '/^fn /,$$p' $$unit >> $@.tmp; done; mv $@.tmp $@

# This is a second entry into the signed Mac host. The owner's neural assets stay in place.
VOICE_RESOURCES ?= $(HOME)/Applications/AienOS.app/Contents/Resources
.PHONY: voice-app
voice-app: build/host.raw src/host/Voice-Info.plist
	@set -eu; umask 077; bundle="build/AienOS Voice.app"; \
	mkdir -p "$$bundle/Contents/MacOS" "$$bundle/Contents/Resources"; \
	plutil -lint src/host/Voice-Info.plist; cp src/host/Voice-Info.plist "$$bundle/Contents/Info.plist"; \
	cp "$(VOICE_RESOURCES)/AienOS.icns" "$$bundle/Contents/Resources/"; \
	cp $< "$$bundle/Contents/MacOS/AienOSVoice"; \
	codesign --force --sign - "$$bundle"; codesign --verify --strict "$$bundle"

build/checked/host.om: build/assembled/host.om
build/checked/guest.om: build/assembled/guest.om
build/checked/guidance.om: build/assembled/guidance.om
build/checked/trial.om: build/assembled/trial.om
build/checked/desktop.om: build/assembled/desktop.om
build/checked/host.om build/checked/guest.om build/checked/guidance.om build/checked/trial.om build/checked/desktop.om: build/checked/%.om: build/check_parts FORCE_AEGIS
	@set -eu; mkdir -p build/parts build/checked; \
	rm -f $@ $@.tmp; cp build/assembled/$*.om $@.input; \
	for id in $$(seq -w 00 99); do \
		name=$*$$id; rc=0; \
		{ printf 'S%s' "$$id"; cat $@.input; } | build/check_parts > build/parts/$$name.om3 || rc=$$?; \
		if [ $$rc = 3 ]; then break; fi; test $$rc = 0; \
		$(MAKE) --no-print-directory build/lowered/$$name.om; \
		file=build/lowered/$$name.om; log=build/logs/$$name; \
		grep -q 'OM3_AEGIS PASS mode=COLD_PROVED' $$log.aegis.txt; \
		grep -q "om3_sha256=$$(shasum -a 256 build/parts/$$name.om3 | cut -d' ' -f1)" $$log.aegis.txt; \
		grep -q "om2_sha256=$$(shasum -a 256 $$file | cut -d' ' -f1)" $$log.aegis.txt; \
		grep -q '"verdict":"CLEAN","functions":'$$(grep -c '^fn ' $$file)',' $$log.scan.json; \
		{ printf 'V%s' "$$id"; cat $@.input; printf '\000'; cat $$file; } | build/check_parts >> $@.tmp; \
		echo "verified $$name"; \
	done; \
	test $$rc = 3; cmp $@.input build/assembled/$*.om; \
	sed -e '1s/^om3$$/om2/' -e '/^@region /d' -e '/^@access /d' $@.input > $@.expected; \
	cmp $@.expected $@.tmp; mv $@.tmp $@

# AienOS-specific ABI. Keep upstream NG and the virtual board compiler unchanged.
build/ng_host: compiler/host_backend.patch $(OMEGA_MV)/seed/ng/ng.units FORCE_AEGIS
	@mkdir -p build
	@set -e; cd "$(OMEGA_MV)"; sed 's/ /  /' seed/ng/ng.units | shasum -a 256 -c - >/dev/null
	patch -s -f -F 0 -o build/host_a64.om "$(OMEGA_MV)/seed/ng/src/a64.om" < $<
	@set -e; { printf 'target a64macos\n'; while read -r hash p; do \
		case "$$p" in seed/ng/src/a64.om) cat build/host_a64.om ;; *) cat "$(OMEGA_MV)/$$p" ;; esac; \
	done < "$(OMEGA_MV)/seed/ng/ng.units"; } > build/ng_host.om
	$(TIMEOUT) 60 $(OMC) < build/ng_host.om > $@.tmp
	chmod +x $@.tmp && codesign -s - -f $@.tmp && mv $@.tmp $@

build/voice/validate.om: $(OMEGA_MV)/seed/ng/ngcheck.units FORCE_AEGIS
	@mkdir -p build/voice
	@set -e; cd "$(OMEGA_MV)"; sed 's/ /  /' seed/ng/ngcheck.units | shasum -a 256 -c - >/dev/null
	@while read -r hash p; do cat "$(OMEGA_MV)/$$p"; done < "$<" >$@

build/voice/kokoro.om: compiler/kokoro_vectors.om
	@mkdir -p build/voice
	$(INSPECTOR) scan --strict $<
	cp $< $@

build/voice/whisper.om: $(OMEGA_MV)/seed/ng/src/ir.om compiler/whisper_vectors.om
	@mkdir -p build/voice
	{ echo 'om2 release'; cat compiler/whisper_vectors.om; } >build/voice/whisper-inspect.om
	$(INSPECTOR) scan --strict build/voice/whisper-inspect.om
	cat $^ >$@

build/voice/%.bin: build/voice/%.om
	{ printf 'target a64macos\n'; cat $<; } | $(TIMEOUT) 30 $(OMC) > $@.tmp
	chmod +x $@.tmp && codesign -s - -f $@.tmp && codesign -v $@.tmp && mv $@.tmp $@

VOICE_PASSES := build/voice/validate.bin build/voice/kokoro.bin build/voice/whisper.bin
build/host.raw build/trial.raw build/desktop.raw: build/%.raw: build/checked/%.om build/ng_aien3 build/ng_host $(VOICE_PASSES)
	{ printf 'target macos\nom2 release\n'; tail -n +2 $<; } > build/$*.ng
	{ printf '@ng front-ir\n'; cat build/$*.ng; } | $(TIMEOUT) 60 build/ng_aien3 > build/$*.front
	$(TIMEOUT) 15 build/voice/validate.bin < build/$*.front
	$(TIMEOUT) 15 build/voice/kokoro.bin < build/$*.front > build/$*.kokoro
	$(TIMEOUT) 15 build/voice/validate.bin < build/$*.kokoro
	$(TIMEOUT) 15 build/voice/whisper.bin < build/$*.kokoro > build/$*.vectors
	$(TIMEOUT) 15 build/voice/validate.bin < build/$*.vectors
	{ printf '@ng opt\n'; cat build/$*.vectors; } | $(TIMEOUT) 60 build/ng_aien3 > build/$*.opt
	$(TIMEOUT) 15 build/voice/validate.bin < build/$*.opt
	{ printf '@ng a64 macho\n'; cat build/$*.opt; } | $(TIMEOUT) 60 build/ng_host > $@.tmp
	chmod +x $@.tmp && codesign -s - -f $@.tmp && codesign -v $@.tmp && mv $@.tmp $@

.PHONY: test-parts test-host test-guest test-interaction-baseline
test-parts: build/checked/host.om build/checked/guest.om
	@set -e; for unit in host guest; do \
		input=build/checked/$$unit.om.input; part=build/lowered/$${unit}00.om; \
		for fault in body header order missing; do \
			case $$fault in \
				body) sed 's/^ret /rex /' $$part ;; \
				header) sed '1s/om2/om3/' $$part ;; \
				order) cat build/lowered/$${unit}01.om ;; \
				missing) sed '$$d' $$part ;; \
			esac > build/checked/$$unit.bad; \
			rc=0; { printf V00; cat $$input; printf '\000'; cat build/checked/$$unit.bad; } | \
				build/check_parts > build/checked/$$unit.reject || rc=$$?; \
			case $$rc in 19|20|21) ;; *) exit 1 ;; esac; \
			test ! -s build/checked/$$unit.reject; echo "Rejected $$unit $$fault (exit $$rc)"; \
		done; \
	done

test-host: build/host.raw
	@set -e; mkdir -p build/qa; cd build/qa; \
	for flag in AIEN_MAC_PORT_CHECK AIEN_ACTION_CHECK AIEN_FLOW_CHECK AIEN_ICON_CHECK AIEN_MARK_CHECK AIEN_GUIDANCE_SCRIPT; do \
		env "$$flag=1" /usr/bin/time -l $(TIMEOUT) 20 ../host.raw > $$flag.log 2>&1 || { cat $$flag.log; exit 1; }; \
		head -n 6 $$flag.log; \
	done

LOCAL_EFI ?= $(HOME)/Applications/AienOS.app/Contents/Resources/Boot/EFI/BOOT/BOOTAA64.EFI
FULL_VM = $(TIMEOUT) -k 2 45 $(QEMU) -machine virt,virtualization=on,gic-version=3,secure=off -cpu max -accel tcg -smp 1 -m 1600M -nodefaults -no-reboot -display none -serial stdio -monitor none -nic none -semihosting-config enable=on,target=native -device loader,file=build/private/full.bin,addr=0x40200000,cpu-num=0,force-raw=on
test-guest: build/guest.raw build/boot_resources build/supervisor.raw build/el2link.bin build/stream.bin build/respack.bin
	@set -eu; umask 077; test -r "$(LOCAL_EFI)"; mkdir -p build/private; \
	rc=0; printf 'Gbad' | build/boot_resources > /dev/null || rc=$$?; test $$rc = 85; \
	{ printf G; head -c 4194304 "$(LOCAL_EFI)"; } | $(TIMEOUT) 10 build/boot_resources > build/private/Canvas.PAK; \
	{ printf G; cat build/supervisor.raw build/guest.raw build/private/Canvas.PAK; } | $(TIMEOUT) 10 build/el2link.bin > build/private/full.bin; \
	dd if=build/stream.bin of=build/private/stream.pad bs=135168 count=1 conv=sync 2>/dev/null; \
	{ printf R; cat "$(LOCAL_EFI)" build/private/stream.pad /usr/bin/dirname; } | $(TIMEOUT) 30 build/boot_resources > build/private/slots; \
	$(TIMEOUT) 30 build/respack.bin <build/private/slots >build/private/data 2>build/private/hdr; \
	cat build/private/hdr build/private/data >build/private/res.img; \
	/usr/bin/time -l $(FULL_VM) -device loader,file=build/private/res.img,addr=0x7a000000,force-raw=on </dev/null >build/logs/complete.log 2>&1; \
	cat build/logs/complete.log; \
	sed '/ real /,$$d' build/logs/complete.log >build/private/serial; \
	sed '/^exit=/d' docs/evidence/m2/el2kernel01.log | cmp - build/private/serial; \
	for off in 40 65792; do \
		cp build/private/res.img build/private/bad.img; \
		printf '\377' | dd of=build/private/bad.img bs=1 seek=$$off conv=notrunc 2>/dev/null; \
		rc=0; $(FULL_VM) -device loader,file=build/private/bad.img,addr=0x7a000000,force-raw=on </dev/null >build/logs/refuse-$$off.log 2>&1 || rc=$$?; \
		test $$rc = 46; grep 'Resource integrity violation rejected' build/logs/refuse-$$off.log; \
	done

test-interaction-baseline: test-parts test-host test-guest test-lower-atomic test-el2 test-el2-macboard

build/control/%.om: src/control/engine.om tests/control/%.om
	@mkdir -p build/control
	cat $^ > $@

build/control/desktop.om: $(COMMAND_UNITS) tests/control/desktop.om tests/control/desktop-words.om
	@mkdir -p build/control
	sed '/^fn /,$$d' src/control/engine.om > $@
	cat tests/control/desktop-words.om >> $@
	sed '1d' src/control/desktop.om >> $@
	sed -n '/^fn /,$$p' src/control/engine.om >> $@
	cat tests/control/desktop.om >> $@

.PHONY: test-desktop
test-desktop: build/control/desktop.bin
	$(TIMEOUT) 10 $<

test-control: test-desktop

.PRECIOUS: build/control/%.om
build/control/%.bin: build/control/%.om
	$(INSPECTOR) scan --strict $<
	{ printf 'target a64macos\n'; cat $<; } | $(TIMEOUT) 30 $(OMC) > $@.tmp
	chmod +x $@.tmp && codesign -s - -f $@.tmp && mv $@.tmp $@

.PHONY: test-control
test-control: build/control/replay.bin build/control/restart.bin
	@set -e; cd build/control; $(TIMEOUT) 10 ./replay.bin; \
	$(TIMEOUT) 10 ./restart.bin </dev/null >pending; \
	$(TIMEOUT) 10 ./restart.bin <pending; \
	rc=0; head -c 135 pending | ./restart.bin || rc=$$?; test $$rc = 32; \
	rc=0; dd if=/dev/zero bs=136 count=1 2>/dev/null | ./restart.bin || rc=$$?; test $$rc = 33

EV_BIN ?= $(HOME)/workspace/omega-evidentia/build/macos
CONTROL_ROOT = 586e65713510d9e5920aea7c5a08d4ae7bdf850608c7328f7075b9c8c73da02e

build/control/bind.om: $(OMEGA_MV)/seed/ng/sha256.om tests/control/bind.om
	@mkdir -p build/control
	printf 'om2\n' > $@; cat $< >> $@
	cat tests/control/bind.om >> $@

build/control/cap_check build/control/cap_exec: build/control/%: $(OMEGA_MV)/seed/ng/om4/%.om
	@mkdir -p build/control
	{ printf 'target a64macos\n'; cat $<; } | $(TIMEOUT) 30 $(OMC) > $@.tmp
	chmod +x $@.tmp && codesign -s - -f $@.tmp && mv $@.tmp $@

.PHONY: test-admission
test-admission: build/control/cap_check build/control/cap_exec build/control/bind.bin
	@set -eu; d=build/control; ev="$(EV_BIN)"; \
	rm -f $$d/admission.omev2 $$d/false.omev2 $$d/admission.om4c; \
	$(TIMEOUT) 15 $$ev/evidentia_store author proofs/admission.evp $$d/admission.omev2; \
	$(TIMEOUT) 15 $$ev/evidentia_kernel_v2 --verify-v2 $$d/admission.omev2 --no-axioms --require-root $(CONTROL_ROOT); \
	$$d/cap_check --check proofs/admission.om4cap; \
	$$d/cap_exec --emit-om4c proofs/admission.om4cap $$d/admission.om4c; \
	$$d/cap_exec --verify-om4c $$d/admission.om4c; \
	cat $$d/admission.om4c $$d/admission.omev2 | $$d/bind.bin; \
	sed 's/(fun u U g)/(fun u U c)/' proofs/admission.evp >$$d/false.evp; \
	$$ev/evidentia_store author $$d/false.evp $$d/false.omev2; \
	rc=0; $$ev/evidentia_kernel_v2 --verify-v2 $$d/false.omev2 --no-axioms || rc=$$?; test $$rc = 76; \
	rc=0; cat $$d/admission.om4c $$d/false.omev2 | $$d/bind.bin || rc=$$?; test $$rc = 72; \
	cp $$d/admission.omev2 $$d/damaged; printf X | dd of=$$d/damaged bs=1 seek=0 conv=notrunc 2>/dev/null; \
	if $$ev/evidentia_kernel_v2 --verify-v2 $$d/damaged --no-axioms; then exit 1; fi

test-control: test-admission

build/parts/control.om3: build/control/replay.om
	@mkdir -p build/parts
	sed '1s/^om2$$/om3/' $< > $@

.PHONY: test-control-lowering
test-control-lowering: build/lowered/control.om
	cmp $< build/control/replay.om
	@set -e; cd build/control; \
	{ printf 'target a64macos\n'; sed '/^fn ix_current /,/^fn ix_allowed /s/^for j ulong 3$$/for j ulong 1/' replay.om; } | $(TIMEOUT) 30 $(OMC) > mutant; \
	chmod +x mutant; codesign -s - -f mutant; rc=0; $(TIMEOUT) 10 ./mutant || rc=$$?; test $$rc = 11

test-control: test-control-lowering

build/assembled/guidance.om: build/assembled/guest.om tests/guidance/messages.om tests/guidance/guest.om
	@set -e; test "$$(grep -c '^diag_log sc_big$$' $<)" = 1; \
	printf 'guide_trial\n' >build/assembled/fixture.call; \
	sed -e '1r tests/guidance/messages.om' -e '/^diag_log sc_big$$/r build/assembled/fixture.call' $< >$@.tmp; \
	cat tests/guidance/guest.om >>$@.tmp; mv $@.tmp $@

.PHONY: test-guidance
test-guidance: build/guidance.raw test-host test-guest
	@set -eu; umask 077; \
	{ printf G; cat build/supervisor.raw build/guidance.raw build/private/Canvas.PAK; } | $(TIMEOUT) 10 build/el2link.bin > build/private/guidance.bin; \
	$(subst full.bin,guidance.bin,$(FULL_VM)) -device loader,file=build/private/res.img,addr=0x7a000000,force-raw=on </dev/null >build/logs/guidance.log 2>&1; \
	grep 'Shared command parsing' build/logs/guidance.log; grep 'Four droid targets' build/logs/guidance.log; grep 'Guest reached its event loop' build/logs/guidance.log

build/assembled/trial.om: build/assembled/host.om tests/guidance/trial.om
	@set -e; test "$$(grep -c '^fn main to int$$' $<)" = 1; \
	sed 's/^fn main to int$$/fn host_normal_entry to int/' $< > $@.tmp; \
	cat tests/guidance/trial.om >> $@.tmp; mv $@.tmp $@

build/assembled/desktop.om: build/assembled/host.om tests/voice/desktop.om
	@set -e; test "$$(grep -c '^fn main to int$$' $<)" = 1; \
	printf 'om3\n' > $@.tmp; sed '/^fn /,$$d' tests/voice/desktop.om >> $@.tmp; \
	sed -e '1d' -e 's/^fn main to int$$/fn desktop_normal_entry to int/' $< >> $@.tmp; \
	sed -n '/^fn /,$$p' tests/voice/desktop.om >> $@.tmp; mv $@.tmp $@

.PHONY: guidance-trial
guidance-trial: build/trial.raw tests/guidance/Info.plist
	@set -eu; bundle="build/AienOS Guidance Trial.app"; \
	mkdir -p "$$bundle/Contents/MacOS"; plutil -lint tests/guidance/Info.plist; \
	cp tests/guidance/Info.plist "$$bundle/Contents/Info.plist"; \
	cp $< "$$bundle/Contents/MacOS/Guidance"; \
	codesign --force --sign - "$$bundle"; codesign --verify --strict "$$bundle"; \
	AIEN_GUIDANCE_SCRIPT=1 $(TIMEOUT) 15 "$$bundle/Contents/MacOS/Guidance"

VOICE_ROOT = f67d9924ffb782c82fd0c4499d2a1537333b83f9975a942d19ee08ffe82bd380
.PHONY: test-voice-policy test-voice test-voice-tools test-voice-running
test-voice-policy: build/control/cap_check build/control/cap_exec build/control/bind.bin
	@set -eu; d=build/control; ev="$(EV_BIN)"; \
	rm -f "$$d/voice.omev2" "$$d/voice-weak.omev2" "$$d/voice.om4c"; \
	cat proofs/admission.evp proofs/voice.evp >"$$d/voice.evp"; \
	$(TIMEOUT) 15 "$$ev/evidentia_store" author "$$d/voice.evp" "$$d/voice.omev2"; \
	$(TIMEOUT) 15 "$$ev/evidentia_kernel_v2" --verify-v2 "$$d/voice.omev2" --no-axioms --require-root $(VOICE_ROOT); \
	"$$d/cap_check" --check proofs/voice.om4cap; \
	"$$d/cap_exec" --emit-om4c proofs/voice.om4cap "$$d/voice.om4c"; \
	"$$d/cap_exec" --verify-om4c "$$d/voice.om4c"; \
	cat "$$d/voice.om4c" "$$d/voice.omev2" | "$$d/bind.bin"; \
	sed 's/(Control.Admit (Control.Admit F C B) G U)/(Control.Admit (Control.Admit C C B) G U)/' "$$d/voice.evp" > "$$d/voice-weak.evp"; \
	"$$ev/evidentia_store" author "$$d/voice-weak.evp" "$$d/voice-weak.omev2"; \
	rc=0; "$$ev/evidentia_kernel_v2" --verify-v2 "$$d/voice-weak.omev2" --no-axioms || rc=$$?; test $$rc = 76; \
	rc=0; cat "$$d/voice.om4c" "$$d/voice-weak.omev2" | "$$d/bind.bin" || rc=$$?; test $$rc = 72; \
	cp "$$d/voice.omev2" "$$d/voice-bad.omev2"; printf X | dd of="$$d/voice-bad.omev2" bs=1 seek=0 conv=notrunc 2>/dev/null; \
	if "$$ev/evidentia_kernel_v2" --verify-v2 "$$d/voice-bad.omev2" --no-axioms; then exit 1; fi

test-voice-tools: build/host.raw
	@set -eu; for name in kokoro whisper validate; do \
		if printf 'bad' | $(TIMEOUT) 10 build/voice/$$name.bin >build/voice/$$name.reject; then exit 1; fi; \
		test ! -s build/voice/$$name.reject; \
	done; \
	if $(TIMEOUT) 15 build/voice/kokoro.bin <build/host.kokoro >build/voice/repeat-ko.reject; then exit 1; fi; \
	if $(TIMEOUT) 15 build/voice/whisper.bin <build/host.vectors >build/voice/repeat-wh.reject; then exit 1; fi; \
	test ! -s build/voice/repeat-ko.reject; test ! -s build/voice/repeat-wh.reject

# Local speech is generated in memory. No microphone, window chooser or external app actions.
test-voice: voice-app build/desktop.raw test-control test-voice-policy test-voice-tools
	@set -eu; umask 077; mkdir -p build/desk; cd build/desk; \
	voice="../AienOS Voice.app/Contents/MacOS/AienOSVoice"; \
	AIEN_VOICE_PROBE=1 $(TIMEOUT) 15 "$$voice"; \
	AIEN_VOICE_SNAPSHOT=1 $(TIMEOUT) 15 "$$voice"; \
	AIEN_VOICE_MOTION=1 $(TIMEOUT) 20 ../desktop.raw; test -s voice-motion.gif; \
	for image in voice compact reply voice-long droid still dark light contrast; do test -s "$$image.png"; done; \
	AIEN_VOICE_Q4=1 $(TIMEOUT) 12 ../desktop.raw; \
	AIEN_VOICE_PRIVACY=1 $(TIMEOUT) 12 ../desktop.raw; \
	rc=0; AIEN_VOICE_Q4_BAD=1 $(TIMEOUT) 12 ../desktop.raw || rc=$$?; test $$rc = 74; \
	AIEN_LOCAL_VOICE=1 $(TIMEOUT) 60 ../desktop.raw

# The probe and image capture launch the same bundle ID. Let them exit before
# requiring a unique, already-running application in the read-only check.
test-voice-running: build/desktop.raw $(filter test-voice,$(MAKECMDGOALS))
	AIEN_RUNNING_VOICE=1 $(TIMEOUT) 10 $<

# Check the archived preview against its immutable parents, including a broken pin.
# Keep this separate from development builds, which intentionally change the inputs.
IMMORTAL ?= $(HOME)/workspace/omega-immortal
.PHONY: test-voice-lineage
test-voice-lineage: test-voice build/guest.raw build/checked/guidance.om
	@mkdir -p build/lineage
	git show 776d9ae783bf4490c71feb9b81017eb8cfa7607d:src/control/engine.om > build/lineage/parent-control.om
	git show 8e996564b6f6a2e90612f3d9db9f84012cee3c5e:src/host/host.om > build/lineage/parent-host.om
	cp "$(IMMORTAL)/om/contract_check.om" build/lineage/contract_check.om
	grep '^CHECKER_SHA256=' docs/evidence/voice.pin | sed 's|^CHECKER_SHA256=\(.*\)|\1  build/lineage/contract_check.om|' | shasum -a 256 -c -
	$(INSPECTOR) scan --strict build/lineage/contract_check.om
	{ printf 'target a64macos\n'; cat build/lineage/contract_check.om; } | $(TIMEOUT) 30 $(OMC) >build/lineage/contract_check.tmp
	@set -eu; d=build/lineage; chmod +x $$d/contract_check.tmp; codesign -s - -f $$d/contract_check.tmp; \
	codesign -v $$d/contract_check.tmp; mv $$d/contract_check.tmp $$d/contract_check; \
	$(TIMEOUT) 15 $$d/contract_check verify-pin docs/evidence/voice.pin; \
	sed 's|^REPLAY_PATH=.*|REPLAY_PATH=tests/control/restart.om|' docs/evidence/voice.pin > $$d/wrong.pin; \
	rc=0; $(TIMEOUT) 15 $$d/contract_check verify-pin $$d/wrong.pin || rc=$$?; test $$rc = 3
