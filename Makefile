# build both arches, verify the patch slots survived, register templates
TARGETS := x86_64-pc-windows-msvc i686-pc-windows-msvc
MANIFEST := implant/Cargo.toml
DIST     := dist

.PHONY: all x64 x86 check sections templates sample clean

all: x64 x86

x64:
	cargo build --release --target x86_64-pc-windows-msvc --manifest-path $(MANIFEST)

x86:
	cargo build --release --target i686-pc-windows-msvc --manifest-path $(MANIFEST)

# fail loudly if a slot section got dropped by the linker
sections: x64
	@for sec in .bnc .bnd; do \
	  objdump -h implant/target/x86_64-pc-windows-msvc/release/beacon.exe \
	    | grep -q "$$sec" || { echo "MISSING $$sec section"; exit 1; }; \
	done
	@echo "slots present"

# stage deliverables
check: sections
	@mkdir -p $(DIST)
	@cp implant/target/x86_64-pc-windows-msvc/release/beacon.exe $(DIST)/beacon-x64.exe
	@cp implant/target/x86_64-pc-windows-msvc/release/beacon.dll $(DIST)/beacon-x64.dll
	@cp implant/target/i686-pc-windows-msvc/release/beacon.exe    $(DIST)/beacon-x86.exe
	@cp implant/target/i686-pc-windows-msvc/release/beacon.dll    $(DIST)/beacon-x86.dll
	@echo "staged in $(DIST)/"

# register templates against a server
templates: check
	python server/bcn_server.py --init-template win-x64:$(DIST)/beacon-x64.exe
	python server/bcn_server.py --init-template win-x64-dll:$(DIST)/beacon-x64.dll
	python server/bcn_server.py --init-template win-x86:$(DIST)/beacon-x86.exe
	python server/bcn_server.py --init-template win-x86-dll:$(DIST)/beacon-x86.dll

sample:
	python server/bcn_server.py --sample $(FILE)

clean:
	cargo clean --manifest-path $(MANIFEST)
	rm -rf $(DIST)