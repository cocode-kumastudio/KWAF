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
	python build/test_v264_plugin.py
	python build/test_self_update.py
	python build/test_crip_plugin.py
	python update-server/test_update_api.py
	python build/check_ui_js.py
	python -c "from pathlib import Path;[compile(p.read_text(encoding='utf-8'),str(p),'exec') for p in [p for d in ('plugin/kwaf', 'plugin/kwaf/scripts') for p in Path(d).glob('*.py')]]"
	bash -n build/build_secure.sh install.sh plugin/kwaf/install.sh plugin/kwaf/uninstall.sh plugin/kwaf/kwaf.sh plugin/kwaf/scripts/*.sh

package: verify
	GOOS=linux GOARCH=amd64 OUTPUT=$(CURDIR)/build/dist/kwafd-linux-amd64 bash build/build_secure.sh
	GOOS=linux GOARCH=arm64 OUTPUT=$(CURDIR)/build/dist/kwafd-linux-arm64 bash build/build_secure.sh
	python build/package_bt_plugin.py --kwafd build/dist/kwafd-linux-amd64 --arch amd64 --out build/dist/kwaf-bt-plugin-amd64.zip
	python build/package_bt_plugin.py --kwafd build/dist/kwafd-linux-arm64 --arch arm64 --out build/dist/kwaf-bt-plugin-arm64.zip
	python build/package_bt_plugin.py --arch none --out build/kwaf-$(VERSION)-plugin-only.zip

clean:
	rm -f build/kwafd build/kwaf-*.zip && rm -rf build/dist
