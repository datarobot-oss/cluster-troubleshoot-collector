BUNDLE_NAME ?= datarobot-troubleshoot-collector
VERSION ?= 0.1.0
DIST_DIR ?= dist
BUNDLE_TGZ := $(DIST_DIR)/$(BUNDLE_NAME)-$(VERSION).tar.gz
BUNDLE_SHA256 := $(BUNDLE_TGZ).sha256

BUNDLE_FILES := \
	dr_troubleshoot_collect.py \
	dr_troubleshoot_common.py \
	dr_troubleshoot_privacy.py \
	dr_troubleshoot_scheduler.py \
	run_troubleshoot_collector.sh \
	.env.example \
	requirements.txt \
	README.md \
	COMMANDS.md \
	REPORT_STRUCTURE.md \
	CUSTOMER_GUIDE.md

BUNDLE_FILES += $(wildcard LICENSE NOTICE)

.PHONY: all test bundle clean

all: test bundle

test:
	chmod +x run_troubleshoot_collector.sh
	python3 -m py_compile dr_troubleshoot_collect.py dr_troubleshoot_common.py dr_troubleshoot_privacy.py dr_troubleshoot_scheduler.py scripts/build_bundle.py
	python3 -m unittest discover -s tests -p 'test_*.py'
	python3 dr_troubleshoot_collect.py --dry-run
	./run_troubleshoot_collector.sh --dry-run

bundle: clean
	python3 scripts/build_bundle.py \
		--bundle-name "$(BUNDLE_NAME)" \
		--version "$(VERSION)" \
		--dist-dir "$(DIST_DIR)" \
		$(BUNDLE_FILES)

clean:
	rm -rf "$(DIST_DIR)"
