EMACS ?= emacs
LOAD_PATH := .
ELFILES := selinux-mode.el
TESTFILE := selinux-mode-test.el

.PHONY: compile test check clean

compile:
	$(EMACS) -Q --batch -L $(LOAD_PATH) -f batch-byte-compile $(ELFILES)

test:
	$(EMACS) -Q --batch -L $(LOAD_PATH) -l $(TESTFILE) -f ert-run-tests-batch-and-exit

check: compile test

clean:
	rm -f *.elc
