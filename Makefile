VERSION := $(shell python -c "import json;print(json.load(open('plugin/kwaf/info.json',encoding='utf-8'))['versions'])")

.PHONY: all build secure-build test vet verify package clean

all: verify build test

build:
	cd kwafd && go build -o ../build/kwafd .

test:
	cd kwafd && go test -race ./...

vet:
	cd kwafd && go vet ./...

verify:
	python build/verify_version.py
	python assets_build/verify_assets.py
	python build/test_conflicts_plugin.py
	python build/test_stability_plugin.py
	python -c "from pathlib import Path;[compile(p.read_text(encoding='utf-8'),str(p),'exec') for p in [p for d in ('plugin/kwaf', 'plugin/kwaf/scripts') for p in Path(d).glob('*.py')]]"
	bash -n build/build_secure.sh install.sh plugin/kwaf/install.sh plugin/kwaf/uninstall.sh plugin/kwaf/kwaf.sh plugin/kwaf/scripts/*.sh

package: verify
	python -c "import zipfile,pathlib;root=pathlib.Path('plugin/kwaf');out=pathlib.Path('build/kwaf-$(VERSION).zip');z=zipfile.ZipFile(out,'w',zipfile.ZIP_DEFLATED);[z.write(p,p.relative_to(root.parent)) for p in sorted(root.rglob('*')) if p.is_file() and '__pycache__' not in p.parts];z.close();print(out)"

clean:
	rm -f build/kwafd build/kwaf-*.zip && rm -rf build/dist
