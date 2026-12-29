;;; selinux-mode-test.el --- ERT tests for selinux-mode -*- lexical-binding: t; -*-

;;; Commentary:
;; Run with:
;;   emacs -Q --batch -L . -l selinux-mode-test.el \
;;     -f ert-run-tests-batch-and-exit

;;; Code:

(require 'ert)
(require 'cl-lib)
(require 'seq)
(require 'selinux-mode)

(defun selinux-mode-test--write (file content)
  "Write CONTENT to FILE, creating parent directories."
  (make-directory (file-name-directory file) t)
  (with-temp-file file (insert content)))

(defun selinux-mode-test--write-json (file object)
  "Write OBJECT as JSON to FILE, creating parent directories."
  (make-directory (file-name-directory file) t)
  (let ((encoded (selinux-mode--cache-json-serialize object))
        (coding-system-for-write 'no-conversion))
    (with-temp-file file
      (set-buffer-multibyte nil)
      (insert encoded "\n"))))

(defun selinux-mode-test--policy-info ()
  "Return a sample policy-info plist for tests."
  (selinux-mode--lists-to-policy-info
   (list :policy-file "/tmp/policy"
         :types '("foo_t" "bar_t" "httpd_exec_t" "flatpak_home_t")
         :attributes '("domain" "file_type")
         :roles '("system_r" "object_r")
         :users '("system_u" "user_u")
         :booleans '("allow_execheap" "httpd_can_network_connect")
         :classes '("file" "dir" "filesystem" "association")
         :permissions (mapcar #'car selinux-mode-permission-definitions)
         :permission-classes
         '(("relabelfrom" "dir" "file" "filesystem")
           ("read" "dir" "file")
           ("write" "file")
           ("search" "dir")
           ("quotaget" "filesystem"))
         :permission-owners
         '(("relabelfrom" "class filesystem" "common file")
           ("read" "common file")
           ("write" "class file")
           ("quotaget" "class filesystem")))))

(defmacro selinux-mode-test--with-env (bindings &rest body)
  "Run BODY with fresh caches and temporary directories.
BINDINGS is a list of extra `let' bindings."
  (declare (indent 1))
  `(let* ((selinux-mode--index-cache nil)
          (selinux-mode--local-types-cache nil)
          (selinux-mode--refpolicy-types-cache nil)
          (selinux-mode--fc-regex-cache nil)
          (selinux-mode--shared-fc-regex-cache nil)
          (selinux-mode--policy-info-cache :unset)
          (selinux-mode--policy-info-source nil)
          (selinux-mode--auto-include-directories-cache :unset)
          (selinux-mode--completion-candidate-cache nil)
          (selinux-mode--completion-warm-timer nil)
          (selinux-mode--refpolicy-warm-state nil)
          (selinux-mode--refpolicy-warm-timer nil)
          (selinux-mode--refpolicy-validate-state nil)
          (selinux-mode--refpolicy-validate-timer nil)
          (selinux-mode--refpolicy-check-timer nil)
          (selinux-mode--refpolicy-download-prompted nil)
          (selinux-mode-external-change-check-interval nil)
          (selinux-mode-async-load nil)
          ,@bindings)
     ,@body))

(defun selinux-mode-test--eldoc-at (text target)
  "Insert TEXT in a temp buffer and return eldoc at TARGET."
  (with-temp-buffer
    (insert text)
    (goto-char (point-min))
    (search-forward target)
    (goto-char (match-beginning 0))
    (selinux-mode--eldoc-documentation)))

(defun selinux-mode-test--capf-matches (text &optional setup)
  "Return completion matches after inserting TEXT in a temp buffer.
SETUP, when non-nil, is called in the buffer before completing."
  (with-temp-buffer
    (when setup (funcall setup))
    (insert text)
    (goto-char (point-max))
    (let* ((ctx (selinux-mode-completion-at-point))
           (table (nth 2 ctx))
           (start (nth 0 ctx))
           (end (nth 1 ctx))
           (prefix (buffer-substring-no-properties start end)))
      (all-completions prefix table))))

(defun selinux-mode-test--capf-labels (text &optional setup)
  "Return the affixation labels for completions after TEXT.
SETUP, when non-nil, is called in the buffer before completing."
  (with-temp-buffer
    (when setup (funcall setup))
    (insert text)
    (goto-char (point-max))
    (let* ((ctx (selinux-mode-completion-at-point))
           (prefix (buffer-substring-no-properties
                    (nth 0 ctx) (nth 1 ctx)))
           (candidates (all-completions prefix (nth 2 ctx)))
           (affix (plist-get (nthcdr 3 ctx) :affixation-function)))
      (mapcar (lambda (item) (nth 1 item))
              (funcall affix candidates)))))

(ert-deftest selinux-mode-test-seinfo-permission-classes ()
  (with-temp-buffer
    (insert "Statistics for policy file: /tmp/policy\n"
            "Classes: 2\n"
            "   class file\n"
            "inherits file\n"
            "{\n"
            "  entrypoint\n"
            "}\n"
            "   class dir\n"
            "inherits file\n"
            "{\n"
            "  search\n"
            "}\n"
            "Commons: 1\n"
            "   common file\n"
            "{\n"
            "  read\n"
            "  relabelfrom\n"
            "}\n"
            "Booleans: 1\n"
            "   bool allow_execmem false;\n")
    (let* ((parsed (selinux-mode--parse-seinfo-output))
           (relabel (cdr (assoc "relabelfrom" (plist-get parsed :permission-classes))))
           (read (cdr (assoc "read" (plist-get parsed :permission-classes))))
           (owners (cdr (assoc "relabelfrom" (plist-get parsed :permission-owners)))))
      (should (equal relabel '("dir" "file")))
      (should (member "dir" read))
      (should (member "file" read))
      (should (member "common file" owners))
      (should (equal (plist-get parsed :booleans) '("allow_execmem"))))))

(ert-deftest selinux-mode-test-parse-file-docs-requires ()
  (let* ((root (make-temp-file "seltest-parse-" t))
         (file (expand-file-name "test.if" root)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           file
           (concat
            "########################################\n"
            "## <summary>\n"
            "## Read foo files.\n"
            "## </summary>\n"
            "## <desc>\n"
            "## <p>First paragraph text.</p>\n"
            "## <p>Second paragraph text.</p>\n"
            "## <ul><li>first()</li><li>second()</li></ul>\n"
            "## <p>\n"
            "## type foo_t;\n"
            "## allow foo_t bar_t:file read;\n"
            "## </p>\n"
            "## <param name=\"domain\">\n"
            "## <summary>Domain allowed access.</summary>\n"
            "## </param>\n"
            "#\n"
            "interface(`foo_read',`\n"
            "\tgen_require(`\n"
            "\t\ttype foo_t;\n"
            "\t')\n"
            "\tallow $1 foo_t:file read;\n"
            "')\n"))
          (let* ((entries (selinux-mode--parse-file file))
                 (entry (cl-find "foo_read" entries
                                 :key #'selinux-mode-entry-name
                                 :test #'equal))
                 (type-entry (cl-find-if
                              (lambda (e)
                                (and (equal (selinux-mode-entry-name e) "foo_t")
                                     (equal (selinux-mode-entry-kind e) "type")))
                              entries))
                 (doc (selinux-mode--entry-documentation entry)))
            (should entry)
            (should (equal (selinux-mode-entry-kind entry) "interface"))
            (should (string-match-p "Read foo files\\." doc))
            (should (string-match-p "First paragraph text\\.\n\nSecond paragraph text\\." doc))
            (should (string-match-p "Second paragraph text\\.\n\n- first()" doc))
            (should (string-match-p "- first()\n- second()\n\ntype foo_t;" doc))
            (should (string-match-p "type foo_t;\nallow foo_t bar_t:file read;" doc))
            (should (string-match-p "domain: Domain allowed access\\." doc))
            (should type-entry)
            (should (selinux-mode--entry-required-p type-entry))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-completion-type-sources ()
  (let* ((root (make-temp-file "seltest-comp-" t))
         (inc (expand-file-name "include/" root))
         (proj (expand-file-name "proj/" root)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           (expand-file-name "inc.if" inc)
           "interface(`inc_if',`\n\tgen_require(`\n\t\ttype foo_inc_t;\n\t')\n')\n")
          (selinux-mode-test--write
           (expand-file-name "proj.te" proj)
           "type foo_proj_t;\ntype foo_proj_exec_t;\n")
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory nil)
               (selinux-mode-cache-directory (expand-file-name "cache/" root))
               (selinux-mode--policy-info-cache
                (selinux-mode-test--policy-info)))
            (with-temp-buffer
              (setq buffer-file-name (expand-file-name "proj.te" proj))
              (insert (with-temp-buffer
                        (insert-file-contents (expand-file-name "proj.te" proj))
                        (buffer-string)))
              (selinux-mode)
              (goto-char (point-max))
              (insert " t:foo")
              (let* ((ctx (selinux-mode-completion-at-point))
                     (matches (all-completions
                               (buffer-substring-no-properties
                                (nth 0 ctx) (nth 1 ctx))
                               (nth 2 ctx))))
                (should (member "foo_proj_t" matches))
                (should (member "foo_inc_t" matches))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-completion-extra-kinds-and-context ()
  (let* ((root (make-temp-file "seltest-kinds-" t))
         (inc (expand-file-name "include/" root))
         (proj (expand-file-name "proj/" root))
         (file (expand-file-name "proj.te" proj)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           file "type actual_t, domain;\nallow foo_t bar_t:file read;\n")
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory nil)
               (selinux-mode-cache-directory (expand-file-name "cache/" root))
               (selinux-mode--policy-info-cache (selinux-mode-test--policy-info)))
            (let ((setup (lambda ()
                           (setq default-directory proj)
                           (setq buffer-file-name file)
                           (insert-file-contents file)
                           (goto-char (point-max))
                           (selinux-mode))))
              (should (member "domain"
                              (selinux-mode-test--capf-matches
                               " a:domain" setup)))
              (should (member "system_r"
                              (selinux-mode-test--capf-matches
                               " r:system_r" setup)))
              (should (member "system_u"
                              (selinux-mode-test--capf-matches
                               " u:system_u" setup)))
              (should (member "allow_execheap"
                              (selinux-mode-test--capf-matches
                               " b:allow_execheap" setup)))
              (should (member "file"
                              (selinux-mode-test--capf-matches
                               " c:file" setup)))
              (should (member "relabelfrom"
                              (selinux-mode-test--capf-matches
                               " p:relabelfrom" setup)))
              (let ((context (selinux-mode-test--capf-matches
                              "\nallow foo_t bar_t:file rela" setup)))
                (should (member "relabelfrom" context))
                (should-not (member "files_type" context)))
              ;; Permission completion is restricted to the target class.
              (let ((file-context (selinux-mode-test--capf-matches
                                   "\nallow foo_t bar_t:file " setup))
                    (filesystem-context
                     (selinux-mode-test--capf-matches
                      "\nallow foo_t bar_t:filesystem " setup)))
                (should (member "relabelfrom" file-context))
                (should (member "read" file-context))
                (should-not (member "quotaget" file-context))
                (should (member "quotaget" filesystem-context))
                (should-not (member "read" filesystem-context)))
              ;; Explicit kind prefixes must label only that kind.
              (should (equal (delete-dups
                              (selinux-mode-test--capf-labels
                               " a:dom" setup))
                             '("attribute: ")))
              (should (cl-every
                       (lambda (candidate)
                         (member candidate
                                 '("domain" "file_type")))
                       (selinux-mode-test--capf-matches " a:" setup)))
              (should (equal (delete-dups
                              (selinux-mode-test--capf-labels
                               " c:fi" setup))
                             '("class: ")))
              (should (cl-every
                       (lambda (candidate)
                         (member candidate
                                 '("file" "dir" "filesystem" "association")))
                       (selinux-mode-test--capf-matches " c:" setup)))
              ;; A name that is both a class and a permission stays class
              ;; in c: completion and documentation.
              (should (member "association"
                              (selinux-mode-test--capf-matches
                               " c:assoc" setup)))
              (should (equal (delete-dups
                              (selinux-mode-test--capf-labels
                               " c:assoc" setup))
                             '("class: ")))
              (should (string-match-p
                       "\\`class association: SELinux object class\\."
                       (selinux-mode-documentation
                        "association" "class")))
              (should (string-match-p
                       "\\`permission association:"
                       (selinux-mode-documentation
                        "association" "permission")))
              (should (equal (delete-dups
                              (selinux-mode-test--capf-labels
                               " p:rela" setup))
                             '("permission: ")))
              (should (cl-every
                       (lambda (candidate)
                         (assoc candidate
                                selinux-mode-permission-definitions))
                       (selinux-mode-test--capf-matches " p:" setup)))
              ;; An attribute-like local type entry must not leak into t:.
              (should-not (member "domain"
                                  (selinux-mode-test--capf-matches
                                   " t:dom" setup))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-xref-definitions-skip-requires ()
  (let* ((root (make-temp-file "seltest-xref-" t))
         (inc (expand-file-name "include/" root))
         (proj (expand-file-name "proj/" root)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           (expand-file-name "foo.te" proj)
           "type foo_t;\n")
          (selinux-mode-test--write
           (expand-file-name "reqonly.if" proj)
           "interface(`reqonly_if',`\n\tgen_require(`\n\t\ttype only_required_t;\n\t')\n')\n")
          (selinux-mode-test--write
           (expand-file-name "foo.if" inc)
           (concat "interface(`foo_if',`\n"
                   "\tgen_require(`\n"
                   "\t\ttype foo_t;\n"
                   "\t\ttype only_required_t;\n"
                   "\t\ttype inc_only_required_t;\n"
                   "\t')\n"
                   "')\n"))
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory nil)
               (selinux-mode-cache-directory (expand-file-name "cache/" root))
               (selinux-mode--policy-info-cache (selinux-mode-test--policy-info)))
            (with-temp-buffer
              (setq buffer-file-name (expand-file-name "foo.te" proj))
              (insert "type foo_t;\nallow foo_t bar_t:file relabelfrom;\n")
              (selinux-mode)
              (let* ((defs (xref-backend-definitions
                            'selinux-mode-xref "foo_t"))
                     (files (mapcar (lambda (x)
                                      (xref-file-location-file
                                       (xref-item-location x)))
                                    defs)))
                (should (seq-some (lambda (f) (string-match-p "foo\\.te$" f)) files))
                (should-not (seq-some (lambda (f) (string-match-p "foo\\.if$" f))
                                      files)))
              (should-not (xref-backend-definitions
                           'selinux-mode-xref "relabelfrom"))
              ;; A symbol only present in a gen_require block still resolves.
              (let* ((defs (xref-backend-definitions
                            'selinux-mode-xref "only_required_t"))
                     (summaries (mapcar #'xref-item-summary defs)))
                (should defs)
                (should (seq-some (lambda (summary)
                                    (string-match-p "require" summary))
                                  summaries)))
              ;; A require-only type present only in an include .if still
              ;; resolves through the include index.
              (let* ((defs (xref-backend-definitions
                            'selinux-mode-xref "inc_only_required_t"))
                     (files (mapcar (lambda (item)
                                      (xref-file-location-file
                                       (xref-item-location item)))
                                    defs)))
                (should defs)
                (should (seq-some (lambda (file)
                                    (string-match-p "foo\\.if$" file))
                                  files))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-xref-references ()
  (let* ((root (make-temp-file "seltest-refs-" t))
         (a (expand-file-name "a.te" root))
         (b (expand-file-name "b.te" root)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           a "type foo_t;\ninterface(`foo_if',`\n  allow $1 foo_t:file read;\n')\n")
          (selinux-mode-test--write
           b "# foo_if mentioned only in comment\nallow foo_t foo_t:file foo_if;\n")
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory root)
               (selinux-mode-refpolicy-directory nil)
               (selinux-mode-cache-directory (expand-file-name "cache/" root))
               (default-directory (file-name-as-directory root)))
            (with-current-buffer (find-file-noselect b)
              (let ((refs (xref-backend-references 'selinux-mode-xref "foo_if")))
                (should (>= (length refs) 2))
                (should (seq-some (lambda (x)
                                    (string-match-p "interface(`foo_if'"
                                                    (xref-item-summary x)))
                                  refs))
                (should (seq-some (lambda (x)
                                    (string-match-p "foo_if;" (xref-item-summary x)))
                                  refs))
                (should-not (seq-some (lambda (x)
                                        (string-match-p "comment"
                                                        (xref-item-summary x)))
                                      refs))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-eldoc-documentation ()
  (let* ((root (make-temp-file "seltest-eldoc-" t))
         (inc (expand-file-name "include/" root))
         (proj (expand-file-name "proj/" root)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           (expand-file-name "test.if" inc)
           (concat "## <summary>\n## Read foo files.\n## </summary>\n"
                   "## <param name=\"domain\">\n## <summary>Domain allowed access.</summary>\n## </param>\n"
                   "#\ninterface(`foo_read',`\n\tgen_require(`\n\t\ttype foo_t;\n\t')\n')\n"
                   "## <summary>Simple interface.</summary>\n#\n"
                   "interface(`short_if',`\n')\n"))
          (selinux-mode-test--write
           (expand-file-name "support/obj_perm_sets.spt" inc)
           (concat "## <summary>All non-directory file classes.</summary>\n"
                   "define(`file_class_set', `{ devfile_class_set notdevfile_class_set }')\n"))
          (selinux-mode-test--write
           (expand-file-name "support/all_perms.spt" inc)
           (concat
            "define(`all_filesystem_perms',`{ mount remount unmount getattr relabelfrom relabelto associate quotamod quotaget watch }')\n"
            "define(`long_permission_set',`{ mount remount unmount getattr relabelfrom relabelto associate quotamod quotaget watch read write open close ioctl lock append create unlink rename rmdir search }')\n"))
          (selinux-mode-test--write
           (expand-file-name "proj.te" proj)
           "type foo_t;\nallow foo_t foo_t:file read;\n")
          (selinux-mode-test--write
           (expand-file-name "proj.fc" proj)
           (concat
            "/usr/bin/foo -- gen_context(system_u:object_r:foo_t,s0)\n"
            "/opt/foo/bin -- gen_context(system_u:object_r:foo_t,s0)\n"
            "/usr/local/libexec/foo/helper -- gen_context(system_u:object_r:foo_t,s0)\n"))
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory nil)
               (selinux-mode-cache-directory (expand-file-name "cache/" root))
               (selinux-mode--policy-info-cache (selinux-mode-test--policy-info)))
            ;; Interface docs and location
            (let ((doc (selinux-mode-test--eldoc-at "foo_read(x)" "foo_read")))
              (should (string-match-p "interface foo_read: defined in .*test\\.if:.*(M-\\. to jump)" doc))
              (should (string-match-p "jump)\n\nRead foo files\\." doc))
              (should (string-match-p "Read foo files\\." doc))
              (should (string-match-p "domain: Domain allowed access\\." doc)))
            ;; Class/permission set raw expansions
            (should (equal (selinux-mode-test--eldoc-at
                            "allow foo_t bar_t:file file_class_set;" "file_class_set")
                           "class set file_class_set = { devfile_class_set notdevfile_class_set }\n\nAll non-directory file classes."))
            (should (equal (selinux-mode-test--eldoc-at
                            "allow foo_t bar_t:filesystem all_filesystem_perms;"
                            "all_filesystem_perms")
                           "permission set all_filesystem_perms = { mount remount unmount getattr\nrelabelfrom relabelto associate quotamod quotaget watch }"))
            ;; Long set documentation is wrapped at 78 columns.
            (let ((doc (selinux-mode-test--eldoc-at
                        "allow foo_t bar_t:filesystem long_permission_set;"
                        "long_permission_set")))
              (should (string-match-p "\n" doc))
              (dolist (line (split-string doc "\n"))
                (should (<= (length line) 78))))
            (let ((doc (selinux-mode-documentation "long_permission_set")))
              (should (string-match-p "\n" doc))
              (dolist (line (split-string doc "\n"))
                (should (<= (length line) 78))))
            ;; Permission description and support info
            (let ((doc (selinux-mode-test--eldoc-at
                        "allow foo_t bar_t:file relabelfrom;" "relabelfrom")))
              (should (string-match-p "permission relabelfrom: Change the security context" doc))
              (should (string-match-p "supported by classes dir, file, filesystem" doc)))
            ;; Long permission documentation is wrapped at 78 columns.
            (let ((doc (selinux-mode-test--eldoc-at
                        "allow foo_t bar_t:file associate;" "associate")))
              (should (string-match-p "\n" doc))
              (dolist (line (split-string doc "\n"))
                (should (<= (length line) 78))))
            (let ((doc (selinux-mode-documentation "associate")))
              (should (string-match-p "\n" doc))
              (dolist (line (split-string doc "\n"))
                (should (<= (length line) 78))))
            ;; Types have no eldoc documentation.
            (should-not (selinux-mode-test--eldoc-at
                         "allow foo_t foo_t:file read;" "foo_t"))
            ;; Additional policy-info symbol kinds
            (should (string-match-p
                     "attribute domain"
                     (selinux-mode-test--eldoc-at "typeattribute foo_t domain;" "domain")))
            (should (string-match-p
                     "role system_r"
                     (selinux-mode-test--eldoc-at "role system_r;" "system_r")))
            (should (string-match-p
                     "boolean allow_execheap"
                     (selinux-mode-test--eldoc-at
                      "bool allow_execheap false;" "allow_execheap")))
            (should (string-match-p
                     "class file"
                     (selinux-mode-test--eldoc-at
                      "allow foo_t bar_t:file read;" "file")))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-imenu-and-defun-navigation ()
  (with-temp-buffer
    (insert (concat
             "policy_module(foo, 1.0)\n\n"
             "type foo_t;\n"
             "attribute foo_domain;\n\n"
             "interface(`foo_bar',`\n"
             "\tgen_require(`\n"
             "\t\ttype bar_t;\n"
             "\t')\n"
             "\tallow $1 bar_t:file read;\n"
             "')\n\n"
             "type baz_t;\n"))
    (setq buffer-file-name "/tmp/foo.te")
    (selinux-mode)
    (let ((idx (selinux-mode-imenu-create-index)))
      (should (assoc "Interface" idx))
      (should (member "foo_bar"
                      (mapcar #'car (cdr (assoc "Interface" idx)))))
      (should (member "foo_t"
                      (mapcar #'car (cdr (assoc "Type" idx)))))
      (should-not (member "bar_t"
                          (mapcar #'car (cdr (assoc "Type" idx)))))
      (should (member "foo_domain"
                      (mapcar #'car (cdr (assoc "Attribute" idx))))))
    (goto-char (point-min))
    (search-forward "allow $1")
    (beginning-of-defun)
    (should (looking-at-p "interface(`foo_bar'"))
    (end-of-defun)
    (should (save-excursion (forward-line -1)
                            (looking-at-p "')")))
    (beginning-of-defun)
    (should (looking-at-p "interface(`foo_bar'"))
    (beginning-of-defun)
    (should (looking-at-p "attribute foo_domain"))
    (beginning-of-defun)
    (should (looking-at-p "type foo_t"))
    (beginning-of-defun)
    (should (looking-at-p "policy_module"))
    ;; Repeated end-of-defun advances across top-level forms as usual.
    (goto-char (point-min))
    (search-forward "type foo_t;")
    (beginning-of-line)
    (end-of-defun)
    (let ((first-end (point)))
      (end-of-defun)
      (should (> (point) first-end)))))

(ert-deftest selinux-mode-test-indentation ()
  (with-temp-buffer
    (setq buffer-file-name "/tmp/indent.te")
    (setq indent-tabs-mode nil)
    (insert (concat
             "interface(`foo',`\n"
             "\tgen_require(`\n"
             "\n"
             "\t')\n"
             "\n"
             "allow $1 bar_t:file read;\n"
             "') \n"))
    (goto-char (point-min))
    (forward-line 2)
    (selinux-mode-indent-line)
    (should (= (current-indentation) 16))
    (goto-char (point-min))
    (forward-line 4)
    (selinux-mode-indent-line)
    (should (= (current-indentation) 8)))
  (with-temp-buffer
    (setq buffer-file-name "/tmp/indent.cil")
    (insert "(allow foo\n\n)\n")
    (selinux-mode)
    (goto-char (point-min))
    (forward-line 1)
    (selinux-mode-indent-line)
    (should (= (current-indentation) 4))
    (should (equal (buffer-substring-no-properties
                    (line-beginning-position) (line-end-position))
                   "    "))
    (should-not indent-tabs-mode)
    (forward-line 1)
    (selinux-mode-indent-line)
    (should (= (current-indentation) 0)))
  (with-temp-buffer
    (setq buffer-file-name "/tmp/indent.fc")
    (insert "  /usr/bin/foo -- gen_context(system_u:object_r:foo_t,s0)\n")
    (selinux-mode)
    (goto-char (point-min))
    (selinux-mode-indent-line)
    (should (equal (buffer-string)
                   "  /usr/bin/foo -- gen_context(system_u:object_r:foo_t,s0)\n")))
  (with-temp-buffer
    (setq buffer-file-name "/tmp/indent-if.if")
    (insert "interface(`foo',`\n\n')\n")
    (selinux-mode)
    (should indent-tabs-mode)
    (goto-char (point-min))
    (forward-line 1)
    (selinux-mode-indent-line)
    (should (= (current-indentation) 8))
    (should (equal (buffer-substring-no-properties
                    (line-beginning-position) (line-end-position))
                   "\t"))))

(ert-deftest selinux-mode-test-doc-formatting ()
  (let* ((root (make-temp-file "seltest-doc-" t))
         (file (expand-file-name "foo.if" root)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           file
           (concat
            "## <summary>Short summary.</summary>\n"
            "## <desc>\n"
            "## <p>Short summary. Extra detail that was repeated.</p>\n"
            "## <p>Second paragraph.</p>\n"
            "## </desc>\n"
            "#\n"
            "interface(`foo_if',`\n')\n"))
          (let ((doc (selinux-mode-test--with-env
                         ((selinux-mode-include-directory root)
                          (selinux-mode-refpolicy-directory nil)
                          (selinux-mode-cache-directory
                           (expand-file-name "cache/" root)))
                       (with-temp-buffer
                         (insert-file-contents file)
                         (selinux-mode--documentation-above
                          (save-excursion
                            (goto-char (point-min))
                            (search-forward "interface(`foo_if'")
                            (match-beginning 0)))))))
            (should (string-match-p "Short summary\\.\n\nExtra detail" doc))
            (should (string-match-p "Extra detail that was repeated\\.\n\nSecond paragraph\\." doc))
            (should-not (string-match-p "Short summary\\.\n\nShort summary" doc))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-shared-cache-and-external-changes ()
  (let* ((root (make-temp-file "seltest-cache-" t))
         (ref (expand-file-name "refpolicy/" root))
         (inc (expand-file-name "include/" root))
         (p1 (expand-file-name "proj1/" root))
         (p2 (expand-file-name "proj2/" root)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           (expand-file-name "policy_module.te" ref) "type refpolicy_t;\n")
          (selinux-mode-test--write
           (expand-file-name "one.te" p1) "type proj_one_t;\n")
          (selinux-mode-test--write
           (expand-file-name "two.te" p2) "type proj_two_t;\n")
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory ref)
               (selinux-mode-cache-directory (expand-file-name "cache/" root)))
            (let ((parsed nil)
                  (orig (symbol-function 'selinux-mode--local-type-parse-key)))
              (cl-letf (((symbol-function 'selinux-mode--local-type-parse-key)
                         (lambda (key)
                           (push key parsed)
                           (funcall orig key))))
                (with-current-buffer (find-file-noselect
                                      (expand-file-name "one.te" p1))
                  (setq default-directory p1)
                  (selinux-mode)
                  (setq parsed nil)
                  (should (member "refpolicy_t"
                                  (selinux-mode--local-type-names)))
                  (should (member "proj_one_t"
                                  (selinux-mode--local-type-names)))
                  (should (member (expand-file-name "policy_module.te" ref)
                                  parsed)))
                (let ((b2 (find-file-noselect
                           (expand-file-name "two.te" p2))))
                (with-current-buffer b2
                  (setq default-directory p2)
                  (selinux-mode)
                  (setq parsed nil)
                  (should (member "refpolicy_t"
                                  (selinux-mode--local-type-names)))
                  (should (member "proj_two_t"
                                  (selinux-mode--local-type-names)))
                  ;; Switching project must not reparse refpolicy.
                  (should-not (member (expand-file-name "policy_module.te" ref)
                                      parsed)))
                ;; External changes are picked up after the check interval.
                (selinux-mode-test--write
                 (expand-file-name "policy_module.te" ref)
                 "type refpolicy_t;\ntype refpolicy_new_t;\n")
                (selinux-mode-test--write
                 (expand-file-name "three.te" p2)
                 "type proj_three_t;\n")
                (with-current-buffer b2
                  (let ((selinux-mode-external-change-check-interval 0))
                    (should (member "refpolicy_new_t"
                                    (selinux-mode--local-type-names)))
                    (should (member "proj_three_t"
                                    (selinux-mode--local-type-names))))))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-cache-stale-shape-recovery ()
  (let* ((root (make-temp-file "seltest-stale-" t))
         (file (expand-file-name "foo.te" root)))
    (unwind-protect
        (progn
          (selinux-mode-test--write file "type foo_t;\n")
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory root)
               (selinux-mode-refpolicy-directory nil)
               (selinux-mode-cache-directory (expand-file-name "cache/" root))
               (selinux-mode--policy-info-cache (selinux-mode-test--policy-info)))
            (with-current-buffer (find-file-noselect file)
              ;; Simulate an old/incomplete cache shape.
              (setq selinux-mode--local-types-cache
                    (list :scope (selinux-mode--local-types-scope)
                          :files nil
                          :entries nil
                          :table nil))
              (setq selinux-mode--fc-regex-cache
                    (list :scope (selinux-mode--local-types-scope)
                          :files nil))
              (should (member "foo_t" (selinux-mode--local-type-names))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-xref-identifier-completion-table ()
  (let* ((root (make-temp-file "seltest-xrefcomp-" t))
         (inc (expand-file-name "include/" root))
         (proj (expand-file-name "proj/" root))
         (file (expand-file-name "proj.te" proj)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           (expand-file-name "inc.if" inc)
           "interface(`inc_if',`\n')\n")
          (selinux-mode-test--write
           (expand-file-name "support.spt" inc)
           "define(`inc_macro',`\n')\n")
          (selinux-mode-test--write file "type foo_proj_t;\n")
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory nil)
               (selinux-mode-cache-directory (expand-file-name "cache/" root))
               (selinux-mode--policy-info-cache (selinux-mode-test--policy-info)))
            (with-current-buffer (find-file-noselect file)
              (setq default-directory proj)
              (selinux-mode)
              (let* ((table (xref-backend-identifier-completion-table
                             'selinux-mode-xref))
                     (names (all-completions "" table)))
                (dolist (name '("foo_proj_t" "foo_t" "domain"
                                "system_r" "system_u" "allow_execheap"
                                "file" "relabelfrom" "inc_if" "inc_macro"))
                  (should (member name names)))
                (should (string-match-p
                         "type"
                         (selinux-mode--xref-identifier-annotation
                          "foo_proj_t")))
                (should (string-match-p
                         "interface"
                         (selinux-mode--xref-identifier-annotation
                          "inc_if")))
                (should (string-match-p
                         "macro"
                         (selinux-mode--xref-identifier-annotation
                          "inc_macro")))
                (should (equal (selinux-mode--symbol-kinds "association")
                               '("class" "permission")))
                (should (equal (selinux-mode--symbol-kinds "foo_proj_t")
                               '("type")))
                ;; Minibuffer/xref completion accepts the same kind
                ;; prefixes as in-buffer completion.
                (should (equal (all-completions "m:" table)
                               '("inc_macro")))
                (should (equal (all-completions "i:" table)
                               '("inc_if")))
                (should (equal (all-completions "interface:" table)
                               '("inc_if")))
                (should (member "foo_proj_t"
                                (all-completions "t:" table)))
                (should (member "foo_t" (all-completions "t:" table)))
                (should-not (member "domain"
                                    (all-completions "t:" table)))
                (should-not (member "allow_execheap"
                                    (all-completions "t:" table)))
                (should (equal (all-completions "c:assoc" table)
                               '("association")))
                (should (member "relabelfrom"
                                (all-completions "p:rela" table)))
                (should (member "foo_proj_t"
                                (all-completions "type:" table)))
                (should (member "inc_if"
                                (all-completions "interface:" table)))
                (should (string-match-p
                         "\\`i:inc_if\\|\\`i:inc"
                         (try-completion "i:inc" table)))
                ;; Prefix is stripped by the xref backend if completion
                ;; leaves it in the prompt input.
                (let ((defs (xref-backend-definitions
                             'selinux-mode-xref "i:inc_if")))
                  (should defs)
                  (should (seq-some
                           (lambda (item)
                             (string-match-p "interface"
                                             (xref-item-summary item)))
                           defs))))))
      (delete-directory root t)))))

(ert-deftest selinux-mode-test-describe-symbol-and-cache-info ()
  (let* ((root (make-temp-file "seltest-describe-" t))
         (inc (expand-file-name "include/" root))
         (proj (expand-file-name "proj/" root))
         (te (expand-file-name "foo.te" proj))
         (fc (expand-file-name "foo.fc" proj)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           (expand-file-name "foo.if" inc)
           "interface(`foo_if',`\n')\n")
          (selinux-mode-test--write te "type foo_t;\n")
          (selinux-mode-test--write
           fc "/usr/bin/foo -- gen_context(system_u:object_r:foo_t,s0)\n")
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory nil)
               (selinux-mode-cache-directory (expand-file-name "cache/" root))
               (selinux-mode--policy-info-cache (selinux-mode-test--policy-info)))
            (with-current-buffer (find-file-noselect te)
              (setq default-directory proj)
              (selinux-mode)
              (let ((text (with-current-buffer
                              (selinux-mode--describe-symbol-buffer "foo_t")
                            (buffer-string))))
                (should (string-match-p "SELinux symbol: foo_t" text))
                (should (string-match-p "type" text))
                (should (string-match-p "foo\\.te:1" text))
                (should (string-match-p "File contexts:" text))
                (should (string-match-p "/usr/bin/foo" text)))
              (let ((text (with-current-buffer
                              (selinux-mode--describe-symbol-buffer
                               "relabelfrom")
                            (buffer-string))))
                (should (string-match-p
                         "Supported by classes: dir, file, filesystem" text))
                (should (string-match-p
                         "Declared by: class filesystem, common file" text))
                (should (string-match-p "Kinds: permission" text))
                (should (string-match-p "Change the security context" text)))
              (let ((text (with-current-buffer
                              (selinux-mode--cache-info-buffer)
                            (buffer-string))))
                (should (string-match-p "SELinux mode cache information" text))
                (should (string-match-p "Include directories:" text))
                (should (string-match-p "Policy info:" text))
                (should (string-match-p "Project caches" text))
                (should (string-match-p "Shared caches" text))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-xref-apropos ()
  (let* ((root (make-temp-file "seltest-apropos-" t))
         (inc (expand-file-name "include/" root))
         (proj (expand-file-name "proj/" root))
         (file (expand-file-name "foo.te" proj)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           (expand-file-name "foo.if" inc)
           "interface(`foo_if',`\n')\n")
          (selinux-mode-test--write file "type foo_t;\n")
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory nil)
               (selinux-mode-cache-directory (expand-file-name "cache/" root))
               (selinux-mode--policy-info-cache (selinux-mode-test--policy-info)))
            (with-current-buffer (find-file-noselect file)
              (setq default-directory proj)
              (selinux-mode)
              (let ((items (xref-backend-apropos
                            'selinux-mode-xref "foo")))
                (should items)
                (should (seq-some
                         (lambda (item)
                           (string-match-p "foo_if"
                                           (xref-item-summary item)))
                         items))
                (should (seq-some
                         (lambda (item)
                           (string-match-p "foo_t"
                                           (xref-item-summary item)))
                         items))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-fc-and-cil-completion ()
  (let* ((root (make-temp-file "seltest-context-" t))
         (inc (expand-file-name "include/" root))
         (proj (expand-file-name "proj/" root))
         (te (expand-file-name "foo.te" proj))
         (fc (expand-file-name "foo.fc" proj))
         (cil (expand-file-name "foo.cil" proj)))
    (unwind-protect
        (progn
          (selinux-mode-test--write te "type foo_t;\n")
          (selinux-mode-test--write
           fc "/usr/bin/foo -- gen_context(system_u:object_r:foo_t,s0)\n")
          (selinux-mode-test--write
           cil "(type foo_cil_t)\n(allow foo_t foo_t:file read)\n")
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory nil)
               (selinux-mode-cache-directory (expand-file-name "cache/" root))
               (selinux-mode--policy-info-cache (selinux-mode-test--policy-info)))
            ;; .fc type completion.
            (with-current-buffer (find-file-noselect fc)
              (setq default-directory proj)
              (selinux-mode)
              (goto-char (point-max))
              (insert "/usr/bin/bar -- gen_context(system_u:object_r:foo")
              (let* ((ctx (selinux-mode-completion-at-point))
                     (prefix (buffer-substring-no-properties
                              (nth 0 ctx) (nth 1 ctx)))
                     (candidates (all-completions prefix (nth 2 ctx))))
                (should (member "foo_t" candidates))))
            ;; CIL completion and comment suppression.
            (with-current-buffer (find-file-noselect cil)
              (setq default-directory proj)
              (selinux-mode)
              (goto-char (point-max))
              (insert "\na:dom")
              (let* ((ctx (selinux-mode-completion-at-point))
                     (prefix (buffer-substring-no-properties
                              (nth 0 ctx) (nth 1 ctx)))
                     (candidates (all-completions prefix (nth 2 ctx))))
                (should (member "domain" candidates)))
              (erase-buffer)
              (insert ";; comment dom")
              (goto-char (point-max))
              (should-not (selinux-mode-completion-at-point)))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-fc-cache-external-changes ()
  (let* ((root (make-temp-file "seltest-fcext-" t))
         (inc (expand-file-name "include/" root))
         (ref (expand-file-name "refpolicy/" root))
         (proj (expand-file-name "proj/" root))
         (proj-fc (expand-file-name "proj.fc" proj))
         (ref-fc (expand-file-name "policy.fc" ref)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           proj-fc "/usr/bin/proj -- gen_context(system_u:object_r:foo_t,s0)\n")
          (selinux-mode-test--write
           ref-fc "/usr/lib/ref -- gen_context(system_u:object_r:foo_t,s0)\n")
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory ref)
               (selinux-mode-cache-directory (expand-file-name "cache/" root)))
            (with-current-buffer (find-file-noselect proj-fc)
              (setq default-directory proj)
              (selinux-mode)
              (let ((regexes (selinux-mode--local-type-fc-regexes "foo_t")))
                (should (member "/usr/bin/proj" regexes))
                (should (member "/usr/lib/ref" regexes)))
              (selinux-mode-test--write
               proj-fc
               (concat "/usr/bin/proj -- gen_context(system_u:object_r:foo_t,s0)\n"
                       "/usr/bin/proj2 -- gen_context(system_u:object_r:foo_t,s0)\n"))
              (selinux-mode-test--write
               ref-fc
               (concat "/usr/lib/ref -- gen_context(system_u:object_r:foo_t,s0)\n"
                       "/usr/lib/ref2 -- gen_context(system_u:object_r:foo_t,s0)\n"))
              (let ((selinux-mode-external-change-check-interval 0))
                (let ((regexes (selinux-mode--local-type-fc-regexes "foo_t")))
                  (should (member "/usr/bin/proj2" regexes))
                  (should (member "/usr/lib/ref2" regexes)))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-font-lock-and-mark-defun ()
  (let ((root (make-temp-file "seltest-fontlock-" t)))
    (unwind-protect
        (selinux-mode-test--with-env
            ((selinux-mode-include-directory nil)
             (selinux-mode-refpolicy-directory nil)
             (selinux-mode-cache-directory (expand-file-name "cache/" root))
             (selinux-mode--policy-info-cache
              (selinux-mode-test--policy-info)))
          (with-temp-buffer
            (insert (concat
                     "policy_module(foo, 1.0)\n"
                     "type foo_t;\n"
                     "interface(`foo_if',`\n"
                     "\tallow $1 foo_t:file read;\n"
                     "')\n"
                     "allow foo_t foo_t:file read;\n"))
            (setq buffer-file-name "/tmp/fontlock.te")
            (selinux-mode)
            (font-lock-ensure)
            (cl-flet ((face-of (snippet &optional offset)
                        (goto-char (point-min))
                        (search-forward snippet)
                        (get-text-property
                         (+ (match-beginning 0) (or offset 0))
                         'face)))
              (should (eq (face-of "policy_module")
                          'selinux-mode-m4-face))
              (should (eq (face-of "type foo_t;" (length "type "))
                          'selinux-mode-type-face))
              (should (eq (face-of "interface(`foo_if'")
                          'selinux-mode-m4-face))
              (should (eq (face-of "allow foo_t foo_t:file read;")
                          'selinux-mode-keyword-face))
              (should (eq (face-of "allow foo_t foo_t:file read;"
                                   (length "allow foo_t foo_t:file "))
                          'selinux-mode-permission-face)))
            (goto-char (point-min))
            (search-forward "allow $1")
            (call-interactively #'mark-defun)
            (let ((region (buffer-substring-no-properties
                           (region-beginning) (region-end))))
              (should (string-match-p "interface(`foo_if'" region))
              (should (string-match-p "')" region)))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-mark-defun-nested-interfaces ()
  (with-temp-buffer
    (insert "## <summary>Doc comment above.</summary>\n"
            "#\n"
            "interface(`foo_if',`\n"
            "\tgen_require(`\n"
            "\t\ttype bar_t;\n"
            "\t')\n"
            "\n"
            "\tallow $1 bar_t:file read;\n"
            "')\n"
            "\n"
            "type after_t;\n")
    (setq buffer-file-name "/tmp/mark-nested.if")
    (selinux-mode)
    (goto-char (point-min))
    (search-forward "type bar_t;")
    (goto-char (match-beginning 0))
    (call-interactively #'mark-defun)
    (let ((region (buffer-substring-no-properties
                   (region-beginning) (region-end))))
      (should (string-match-p "\\`interface(`foo_if'" region))
      (should (string-match-p "allow \\$1 bar_t:file read;" region))
      (should (string-match-p "')\\'" region))
      (should-not (string-match-p "Doc comment" region))
      (should-not (string-match-p "after_t" region))))
  ;; Nested column-0 content inside an interface must not terminate it.
  (with-temp-buffer
    (insert "interface(`foo_if',`\n"
            "gen_require(`\n"
            "type bar_t;\n"
            "')\n"
            "allow $1 bar_t:file read;\n"
            "')\n")
    (setq buffer-file-name "/tmp/mark-nested-col0.if")
    (selinux-mode)
    (goto-char (point-min))
    (search-forward "type bar_t;")
    (goto-char (match-beginning 0))
    (call-interactively #'mark-defun)
    (let ((region (buffer-substring-no-properties
                   (region-beginning) (region-end))))
      (should (string-match-p "\\`interface(`foo_if'" region))
      (should (string-match-p "allow \\$1 bar_t:file read;" region))
      (should (string-match-p "')\\'" region)))))

(ert-deftest selinux-mode-test-completion-multiline-and-prefixes ()
  (let* ((root (make-temp-file "seltest-ctx2-" t))
         (inc (expand-file-name "include/" root))
         (proj (expand-file-name "proj/" root))
         (file (expand-file-name "proj.te" proj)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           (expand-file-name "inc.if" inc)
           "interface(`inc_if',`\n')\n")
          (selinux-mode-test--write
           (expand-file-name "support.spt" inc)
           "define(`inc_macro',`\n')\n")
          (selinux-mode-test--write
           (expand-file-name "all_perms.spt" inc)
           (concat
            "define(`foo_perm_set',`{ read write }')\n"
            "define(`bar_dir_set',`{ read search }')\n"
            "define(`baz_fs_set',`{ quotaget }')\n"
            "define(`qux_nested_set',`{ foo_perm_set }')\n"))
          (selinux-mode-test--write
           (expand-file-name "obj_perm_sets.spt" inc)
           "define(`foo_class_set', `{ file dir }')\n")
          (selinux-mode-test--write file "type foo_proj_t;\n")
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory nil)
               (selinux-mode-cache-directory (expand-file-name "cache/" root))
               (selinux-mode--policy-info-cache (selinux-mode-test--policy-info)))
            (let ((setup (lambda ()
                           (setq default-directory proj)
                           (setq buffer-file-name file)
                           (insert-file-contents file)
                           (goto-char (point-max))
                           (selinux-mode))))
              ;; Multi-line permission blocks restrict to the class.
              (let ((candidates
                     (selinux-mode-test--capf-matches
                      "\nallow foo_t bar_t:file {\n    re" setup)))
                (should (member "relabelfrom" candidates))
                (should-not (member "quotaget" candidates)))
              (let ((candidates
                     (selinux-mode-test--capf-matches
                      "\nclass file {\n    re" setup)))
                (should (member "relabelfrom" candidates))
                (should-not (member "quotaget" candidates)))
              ;; xperm rules are also permission contexts.
              (with-temp-buffer
                (setq buffer-file-name "/tmp/xperm.te")
                (insert "allowxperm foo_t bar_t:file ioctl { re")
                (selinux-mode)
                (should (equal (selinux-mode--permission-context-class)
                               "file")))
              (with-temp-buffer
                (setq buffer-file-name "/tmp/xperm2.te")
                (insert "neverallowxperm foo_t bar_t:file ioctl { re")
                (selinux-mode)
                (should (equal (selinux-mode--permission-context-class)
                               "file")))
              ;; All explicit prefix kinds are filtered by membership.
              (should (cl-every
                       (lambda (c) (member c '("system_r" "object_r")))
                       (selinux-mode-test--capf-matches " r:" setup)))
              (should (cl-every
                       (lambda (c) (member c '("system_u" "user_u")))
                       (selinux-mode-test--capf-matches " u:" setup)))
              (should (cl-every
                       (lambda (c)
                         (member c '("allow_execheap"
                                     "httpd_can_network_connect")))
                       (selinux-mode-test--capf-matches " b:" setup)))
              (should (equal (selinux-mode-test--capf-matches
                              " i:inc" setup)
                             '("inc_if")))
              (should (equal (selinux-mode-test--capf-matches
                              " m:inc" setup)
                             '("inc_macro")))
              (should (equal (selinux-mode-test--capf-matches
                              " ps:foo" setup)
                             '("foo_perm_set")))
              ;; p:/ps: in a rule are restricted to the target class.
              (let ((candidates
                     (selinux-mode-test--capf-matches
                      "\nallow foo_t bar_t:file p:" setup)))
                (should (member "relabelfrom" candidates))
                (should (member "read" candidates))
                (should (member "write" candidates))
                (should-not (member "quotaget" candidates))
                (should-not (member "search" candidates)))
              (let ((candidates
                     (selinux-mode-test--capf-matches
                      "\nallow foo_t bar_t:file ps:" setup)))
                (should (member "foo_perm_set" candidates))
                (should (member "qux_nested_set" candidates))
                (should-not (member "bar_dir_set" candidates))
                (should-not (member "baz_fs_set" candidates)))
              (let ((candidates
                     (selinux-mode-test--capf-matches
                      "\nallow foo_t bar_t:filesystem p:" setup)))
                (should (member "quotaget" candidates))
                (should-not (member "write" candidates)))
              (let ((candidates
                     (selinux-mode-test--capf-matches
                      "\nallow foo_t bar_t:dir ps:" setup)))
                (should (member "bar_dir_set" candidates))
                (should-not (member "foo_perm_set" candidates)))
              (let ((candidates
                     (selinux-mode-test--capf-matches
                      "\nallow foo_t bar_t:file {\n    ps:" setup)))
                (should (member "foo_perm_set" candidates))
                (should-not (member "bar_dir_set" candidates)))
              (let ((candidates
                     (selinux-mode-test--capf-matches
                      "\nallow foo_t bar_t:file " setup)))
                (should (member "foo_perm_set" candidates))
                (should-not (member "bar_dir_set" candidates)))
              ;; Class position after target: completes only classes/class sets.
              (let ((candidates
                     (selinux-mode-test--capf-matches
                      "\nallow foo_t bar_t:" setup)))
                (should (member "file" candidates))
                (should (member "association" candidates))
                (should (member "foo_class_set" candidates))
                (should-not (member "foo_proj_t" candidates))
                (should-not (member "relabelfrom" candidates))
                (should-not (member "allow_execheap" candidates))
                (should
                 (cl-every
                  (lambda (label)
                    (member label '("class: " "class-set: ")))
                  (selinux-mode-test--capf-labels
                   "\nallow foo_t bar_t:" setup))))
              (should (equal
                       (selinux-mode-test--capf-matches
                        "\nallow foo_t bar_t:assoc" setup)
                       '("association")))
              (should (equal
                       (selinux-mode-test--capf-labels
                        "\nallow foo_t bar_t:assoc" setup)
                       '("class: ")))
              (should (equal
                       (selinux-mode-test--capf-matches
                        "\nallow foo_t bar_t:foo_class" setup)
                       '("foo_class_set")))
              (should (equal
                       (selinux-mode-test--capf-labels
                        "\nallow foo_t bar_t:foo_class" setup)
                       '("class-set: ")))
              (should (member
                       "file"
                       (selinux-mode-test--capf-matches
                        "\nallow foo_t bar_t:c:" setup)))
              (should-not
               (member "foo_class_set"
                       (selinux-mode-test--capf-matches
                        "\nallow foo_t bar_t:c:" setup)))
              (should (equal
                       (selinux-mode-test--capf-matches
                        "\nallow foo_t bar_t:cs:" setup)
                       '("foo_class_set")))
              (should-not
               (selinux-mode-test--capf-matches
                "\nallow foo_t bar_t:p:" setup))
              (should (member
                       "filesystem"
                       (selinux-mode-test--capf-matches
                        "\ntype_transition foo_t bar_t:fi" setup)))
              (should (equal (selinux-mode-test--capf-matches
                              " cs:foo" setup)
                             '("foo_class_set")))
              ;; Point inside an existing class token works too.
              (with-temp-buffer
                (setq buffer-file-name "/tmp/class-pos.te")
                (insert "allow foo_t bar_t:file read;\n")
                (selinux-mode)
                (goto-char (point-min))
                (search-forward "file")
                (goto-char (match-beginning 0))
                (let* ((ctx (selinux-mode-completion-at-point))
                       (table (nth 2 ctx))
                       (start (nth 0 ctx))
                       (end (nth 1 ctx))
                       (prefix (buffer-substring-no-properties start end)))
                  (should (member "file" (all-completions prefix table)))
                  (should-not (member "foo_proj_t"
                                      (all-completions prefix table)))
                  (should-not (selinux-mode--permission-context-class))))
              ;; Prefix boundary checks.
              (with-temp-buffer
                (setq buffer-file-name "/tmp/bounds.te")
                (insert "x class-set:foo")
                (selinux-mode)
                (goto-char (point-max))
                (should (equal (nth 2 (selinux-mode--completion-bounds))
                               "class-set")))
              (with-temp-buffer
                (setq buffer-file-name "/tmp/bounds.fc")
                (insert "gen_context(system_u:object_r:foo")
                (selinux-mode)
                (goto-char (point-max))
                (should (null (nth 2 (selinux-mode--completion-bounds)))))
              ;; Comment lines yield no completion.
              (with-temp-buffer
                (setq buffer-file-name "/tmp/comment.te")
                (insert "# foo_t")
                (selinux-mode)
                (goto-char (point-max))
                (should-not (selinux-mode-completion-at-point))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-imenu-all-file-types ()
  (let* ((root (make-temp-file "seltest-imenu-all-" t))
         (te (expand-file-name "example.te" root))
         (ifile (expand-file-name "example.if" root))
         (spt (expand-file-name "example.spt" root))
         (fc (expand-file-name "example.fc" root))
         (cil (expand-file-name "example.cil" root)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           te
           (concat
            "policy_module(example, 1.0)\n"
            "type example_t;\n"
            "type example_exec_t;\n"
            "attribute example_domain;\n"
            "role example_r;\n"
            "user example_u;\n"
            "bool example_bool false;\n"
            "tunable example_tunable false;\n"
            "class example_class { read };\n"
            "common example_common { getattr };\n"
            "sid example_sid;\n"
            "gen_require(`\n"
            "\ttype required_only_t;\n"
            "\tattribute required_attr;\n"
            "')\n"
            "require {\n"
            "\ttype block_required_t;\n"
            "\trole block_required_r;\n"
            "}\n"
            "allow example_t example_exec_t:file read;\n"))
          (selinux-mode-test--write
           ifile
           (concat "interface(`example_if',`\n')\n"
                   "template(`example_template',`\n')\n"))
          (selinux-mode-test--write
           spt "define(`example_macro',`\n')\n")
          (selinux-mode-test--write
           fc "/usr/bin/example -- gen_context(system_u:object_r:example_t,s0)\n")
          (selinux-mode-test--write
           cil
           (concat "(type example_cil_t)\n"
                   "(typealias example_alias_t)\n"
                   "(role example_cil_r)\n"
                   "(user example_cil_u)\n"
                   "(boolean example_cil_bool true)\n"
                   "(tunable example_cil_tunable false)\n"
                   "(class example_cil_class (read))\n"
                   "(common example_cil_common (getattr))\n"
                   "(sid example_cil_sid)\n"))
          (cl-flet ((index-for (path)
                      (with-temp-buffer
                        (setq buffer-file-name path)
                        (insert-file-contents path)
                        (selinux-mode)
                        (selinux-mode-imenu-create-index))))
            (let* ((idx (index-for te))
                   (names (lambda (category)
                            (mapcar #'car
                                    (cdr (assoc category idx))))))
              (should (member "example_t" (funcall names "Type")))
              (should (member "example_exec_t" (funcall names "Type")))
              (should (member "example_domain" (funcall names "Attribute")))
              (should (member "example_r" (funcall names "Role")))
              (should (member "example_u" (funcall names "User")))
              (should (member "example_bool" (funcall names "Boolean")))
              (should (member "example_tunable" (funcall names "Boolean")))
              (should (member "example_class" (funcall names "Class")))
              (should (member "example_common" (funcall names "Class")))
              (should (member "example_sid" (funcall names "SID")))
              (should-not (member "required_only_t"
                                  (funcall names "Type")))
              (should-not (member "block_required_t"
                                  (funcall names "Type")))
              (should-not (member "block_required_r"
                                  (funcall names "Role"))))
            (let* ((idx (index-for ifile))
                   (names (lambda (category)
                            (mapcar #'car
                                    (cdr (assoc category idx))))))
              (should (member "example_if" (funcall names "Interface")))
              (should (member "example_template"
                              (funcall names "Template"))))
            (let* ((idx (index-for spt))
                   (names (lambda (category)
                            (mapcar #'car
                                    (cdr (assoc category idx))))))
              (should (member "example_macro" (funcall names "Macro"))))
            (should-not (index-for fc))
            (let* ((idx (index-for cil))
                   (names (lambda (category)
                            (mapcar #'car
                                    (cdr (assoc category idx))))))
              (should (member "example_cil_t" (funcall names "Type")))
              (should (member "example_alias_t" (funcall names "Type")))
              (should (member "example_cil_r" (funcall names "Role")))
              (should (member "example_cil_u" (funcall names "User")))
              (should (member "example_cil_bool"
                              (funcall names "Boolean")))
              (should (member "example_cil_tunable"
                              (funcall names "Boolean")))
              (should (member "example_cil_class"
                              (funcall names "Class")))
              (should (member "example_cil_common"
                              (funcall names "Class")))
              (should (member "example_cil_sid" (funcall names "SID"))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-defun-navigation-args-and-cil ()
  (with-temp-buffer
    (insert (concat "policy_module(foo, 1.0)\n"
                    "type foo_t;\n"
                    "attribute attr;\n"
                    "allow foo_t foo_t:file read;\n"))
    (setq buffer-file-name "/tmp/defun.te")
    (selinux-mode)
    (goto-char (point-min))
    (beginning-of-defun)
    (should (looking-at-p "policy_module"))
    (search-forward "allow foo_t")
    (beginning-of-defun 2)
    (should (looking-at-p "attribute attr;"))
    (let ((before (point)))
      (beginning-of-defun -1)
      (should (> (point) before)))
    (goto-char (point-min))
    (search-forward "allow foo_t")
    (end-of-defun 2)
    (should (>= (point) (- (point-max) 1))))
  (with-temp-buffer
    (insert "(type foo_decl_t)\n\n(role foo_role)\n")
    (setq buffer-file-name "/tmp/defun.cil")
    (selinux-mode)
    (goto-char (point-min))
    (search-forward "(role")
    (beginning-of-defun)
    (should (looking-at-p "(role foo_role)"))
    (beginning-of-defun)
    (should (looking-at-p "(type foo_decl_t)"))
    (end-of-defun)
    (let ((first-end (point)))
      (end-of-defun)
      (should (> (point) first-end)))))

(ert-deftest selinux-mode-test-cache-invalidation-and-refresh ()
  (let* ((root (make-temp-file "seltest-invalidate-" t))
         (inc (expand-file-name "include/" root))
         (ref (expand-file-name "refpolicy/" root))
         (proj (expand-file-name "proj/" root))
         (cache (expand-file-name "cache/" root))
         (proj-te (expand-file-name "proj.te" proj))
         (proj-fc (expand-file-name "proj.fc" proj))
         (ref-te (expand-file-name "policy.te" ref))
         (ref-fc (expand-file-name "policy.fc" ref)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           (expand-file-name "inc.if" inc)
           "interface(`inc_if',`\n')\n")
          (selinux-mode-test--write proj-te "type proj_t;\n")
          (selinux-mode-test--write
           proj-fc "/usr/bin/proj -- gen_context(system_u:object_r:proj_t,s0)\n")
          (selinux-mode-test--write ref-te "type refpolicy_t;\n")
          (selinux-mode-test--write
           ref-fc "/usr/lib/ref -- gen_context(system_u:object_r:refpolicy_t,s0)\n")
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory ref)
               (selinux-mode-cache-directory cache)
               (selinux-mode--policy-info-cache (selinux-mode-test--policy-info)))
            (with-current-buffer (find-file-noselect proj-te)
              (setq default-directory proj)
              (selinux-mode)
              (should (member "proj_t" (selinux-mode--local-type-names)))
              (should (member "refpolicy_t" (selinux-mode--local-type-names)))
              (should (member "/usr/bin/proj"
                              (selinux-mode--local-type-fc-regexes "proj_t")))
              (should (member "/usr/lib/ref"
                              (selinux-mode--local-type-fc-regexes
                               "refpolicy_t")))
              ;; Saving the project type file invalidates and refreshes it.
              (goto-char (point-max))
              (insert "type proj_saved_t;\n")
              (save-buffer)
              (should (member "proj_saved_t"
                              (selinux-mode--local-type-names)))
              ;; Saving the project .fc file invalidates and refreshes it.
              (with-current-buffer (find-file-noselect proj-fc)
                (selinux-mode)
                (goto-char (point-max))
                (insert "/usr/bin/proj2 -- gen_context(system_u:object_r:proj_t,s0)\n")
                (save-buffer))
              (should (member "/usr/bin/proj2"
                              (selinux-mode--local-type-fc-regexes "proj_t")))
              ;; Saving a refpolicy type file invalidates the shared cache.
              (with-current-buffer (find-file-noselect ref-te)
                (selinux-mode)
                (goto-char (point-max))
                (insert "type refpolicy_saved_t;\n")
                (save-buffer))
              (should (member "refpolicy_saved_t"
                              (selinux-mode--local-type-names)))
              ;; Saving a refpolicy .fc file invalidates the shared fc cache.
              (with-current-buffer (find-file-noselect ref-fc)
                (selinux-mode)
                (goto-char (point-max))
                (insert "/usr/lib/ref2 -- gen_context(system_u:object_r:refpolicy_t,s0)\n")
                (save-buffer))
              (should (member "/usr/lib/ref2"
                              (selinux-mode--local-type-fc-regexes
                               "refpolicy_t")))
              ;; refresh clears all in-memory caches and rewrites index cache.
              (let ((selinux-mode-use-seinfo nil))
                (selinux-mode-refresh-cache))
              (should-not selinux-mode--local-types-cache)
              (should-not selinux-mode--refpolicy-types-cache)
              (should-not selinux-mode--fc-regex-cache)
              (should-not selinux-mode--shared-fc-regex-cache)
              (let ((index-file (expand-file-name "index-cache.json" cache)))
                (should (file-readable-p index-file))
                (with-temp-buffer
                  (insert-file-contents index-file)
                  (let ((object (json-parse-buffer
                                 :object-type 'hash-table
                                 :array-type 'array
                                 :null-object nil
                                 :false-object nil)))
                    (should (equal (gethash "kind" object) "index"))
                    (should (equal (gethash "version" object) 9))))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-cache-corruption-and-unsaved-buffer ()
  (let* ((root (make-temp-file "seltest-corrupt-" t))
         (inc (expand-file-name "include/" root))
         (cache (expand-file-name "cache/" root))
         (unsaved (expand-file-name "unsaved.te" root)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           (expand-file-name "inc.if" inc)
           "interface(`inc_if',`\n')\n")
          (make-directory cache t)
          (selinux-mode-test--write
           (expand-file-name "index-cache.json" cache)
           "not valid json (")
          (selinux-mode-test--write
           (expand-file-name "seinfo-cache.json" cache)
           "not valid json (")
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory nil)
               (selinux-mode-cache-directory cache)
               (selinux-mode-use-seinfo nil))
            ;; Corrupt cache files are ignored.
            (should-not (selinux-mode--read-index-cache
                         (selinux-mode--include-directories)))
            (should-not (selinux-mode--read-policy-info-cache))
            (let ((index (selinux-mode--index)))
              (should (gethash "inc_if" index)))
            ;; Version mismatch is rejected and rebuilt.
            (let ((table (make-hash-table :test #'equal)))
              (puthash "stale_if"
                       (list (selinux-mode-entry-create
                              :name "stale_if" :kind "interface"
                              :file (expand-file-name "inc.if" inc)
                              :line 1 :column 0))
                       table)
              (let ((payload (selinux-mode--index-cache-payload
                              (selinux-mode--include-directories)
                              table)))
                (plist-put payload :version 8)
                (selinux-mode-test--write-json
                 (expand-file-name "index-cache.json" cache)
                 (selinux-mode--cache-json-encode-index payload))))
            (should-not (selinux-mode--read-index-cache
                         (selinux-mode--include-directories)))
            (setq selinux-mode--index-cache nil)
            (should (gethash "inc_if" (selinux-mode--index)))
            ;; A modified unsaved buffer contributes local types.
            (with-temp-buffer
              (setq buffer-file-name unsaved)
              (insert "type unsaved_t;\n")
              (selinux-mode)
              (should (member "unsaved_t"
                              (selinux-mode--local-type-names))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-cache-throttling-and-shared-fc ()
  (let* ((root (make-temp-file "seltest-throttle-" t))
         (inc (expand-file-name "include/" root))
         (ref (expand-file-name "refpolicy/" root))
         (p1 (expand-file-name "p1/" root))
         (p2 (expand-file-name "p2/" root))
         (f1 (expand-file-name "one.te" p1))
         (f2 (expand-file-name "two.te" p2))
         (ref-fc (expand-file-name "policy.fc" ref)))
    (unwind-protect
        (progn
          (selinux-mode-test--write f1 "type one_t;\n")
          (selinux-mode-test--write f2 "type two_t;\n")
          (selinux-mode-test--write
           ref-fc "/usr/lib/ref -- gen_context(system_u:object_r:one_t,s0)\n")
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory ref)
               (selinux-mode-cache-directory (expand-file-name "cache/" root)))
            (let ((b1 (find-file-noselect f1)))
            (with-current-buffer b1
              (setq default-directory p1)
              (selinux-mode)
              (should (member "one_t" (selinux-mode--local-type-names)))
              ;; External change within the interval is not reparsed.
              (let ((parsed nil)
                    (orig (symbol-function
                           'selinux-mode--local-type-parse-key)))
                (selinux-mode-test--write f1 "type one_t;\ntype one_external_t;\n")
                (cl-letf (((symbol-function
                            'selinux-mode--local-type-parse-key)
                           (lambda (key)
                             (push key parsed)
                             (funcall orig key))))
                  (let ((selinux-mode-external-change-check-interval 100))
                    (should-not (member "one_external_t"
                                        (selinux-mode--local-type-names)))
                    (should-not parsed))
                  (let ((selinux-mode-external-change-check-interval 0))
                    (should (member "one_external_t"
                                    (selinux-mode--local-type-names)))
                    (should parsed)))))
            ;; Shared .fc cache is reused across projects.
            (let ((parsed nil)
                  (orig (symbol-function 'selinux-mode--fc-regex-parse-file)))
              (cl-letf (((symbol-function 'selinux-mode--fc-regex-parse-file)
                         (lambda (file)
                           (push file parsed)
                           (funcall orig file))))
                (with-current-buffer b1
                  (setq default-directory p1)
                  (selinux-mode)
                  (setq parsed nil)
                  (should (member "/usr/lib/ref"
                                  (selinux-mode--local-type-fc-regexes
                                   "one_t")))
                  (should (member ref-fc parsed)))
                (with-current-buffer (find-file-noselect f2)
                  (setq default-directory p2)
                  (selinux-mode)
                  (setq parsed nil)
                  (should (member "/usr/lib/ref"
                                  (selinux-mode--local-type-fc-regexes
                                   "one_t")))
                  (should-not (member ref-fc parsed))))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-seinfo-parsing-all-sections ()
  (with-temp-buffer
    (insert (concat
             "Statistics for policy file: /tmp/policy.33\n"
             "Classes: 3\n"
             "   class file\n"
             "inherits dir\n"
             "inherits file_common\n"
             "{\n"
             "  read\n"
             "  write\n"
             "}\n"
             "   class dir\n"
             "inherits file\n"
             "{\n"
             "  search\n"
             "}\n"
             "   class unix_stream_socket\n"
             "{\n"
             "  connectto\n"
             "  ioctl\n"
             "}\n"
             "Commons: 1\n"
             "   common file_common\n"
             "{\n"
             "  getattr\n"
             "  open\n"
             "}\n"
             "Types: 3\n"
             "   type foo_t alias foo_alias\n"
             "   type bar_t\n"
             "Type Attributes: 2\n"
             "   attribute domain\n"
             "   attribute file_type\n"
             "Roles: 2\n"
             "   role system_r\n"
             "   role object_r\n"
             "Users: 2\n"
             "   user system_u\n"
             "   user user_u\n"
             "Booleans: 2\n"
             "   bool allow_execmem false;\n"
             "   bool allow_execheap false;\n"))
    (let* ((parsed (selinux-mode--parse-seinfo-output))
           (classes (cdr (assoc "read"
                                (plist-get parsed :permission-classes))))
           (search-classes
            (cdr (assoc "search"
                        (plist-get parsed :permission-classes))))
           (getattr-classes
            (cdr (assoc "getattr"
                        (plist-get parsed :permission-classes))))
           (connectto-classes
            (cdr (assoc "connectto"
                        (plist-get parsed :permission-classes))))
           (read-owners
            (cdr (assoc "read"
                        (plist-get parsed :permission-owners))))
           (getattr-owners
            (cdr (assoc "getattr"
                        (plist-get parsed :permission-owners)))))
      (should (equal (plist-get parsed :policy-file) "/tmp/policy.33"))
      (should (equal (plist-get parsed :types)
                     '("bar_t" "foo_alias" "foo_t")))
      (should (equal (plist-get parsed :attributes)
                     '("domain" "file_type")))
      (should (equal (plist-get parsed :roles)
                     '("object_r" "system_r")))
      (should (equal (plist-get parsed :users)
                     '("system_u" "user_u")))
      (should (equal (plist-get parsed :booleans)
                     '("allow_execheap" "allow_execmem")))
      (should (equal (plist-get parsed :classes)
                     '("dir" "file" "unix_stream_socket")))
      (should (equal classes '("dir" "file")))
      (should (equal search-classes '("dir" "file")))
      (should (equal getattr-classes '("dir" "file")))
      (should (equal connectto-classes '("unix_stream_socket")))
      (should (equal read-owners '("class file")))
      (should (equal getattr-owners '("common file_common")))
      (should (member "open" (plist-get parsed :permissions)))))
  ;; Empty/malformed output yields an empty, non-error result.
  (with-temp-buffer
    (insert "garbage output\n")
    (let ((parsed (selinux-mode--parse-seinfo-output)))
      (should-not (plist-get parsed :policy-file))
      (should-not (plist-get parsed :types))
      (should-not (plist-get parsed :permissions)))))

(ert-deftest selinux-mode-test-xref-fallbacks-and-modified-buffer ()
  (let* ((root (make-temp-file "seltest-xreffb-" t))
         (inc (expand-file-name "include/" root))
         (ref (expand-file-name "refpolicy/" root))
         (proj (expand-file-name "proj/" root))
         (proj-file (expand-file-name "proj.te" proj))
         (ref-file (expand-file-name "policy.te" ref))
         (fc-file (expand-file-name "foo.fc" proj))
         (cil-file (expand-file-name "test.cil" proj))
         (installed-fc (expand-file-name "file_contexts" root)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           proj-file
           (concat "require {\n"
                   "\ttype only_req_t;\n"
                   "\trole only_req_role;\n"
                   "}\n"
                   "type foo_t;\n"))
          (selinux-mode-test--write ref-file "type remote_t;\n")
          (selinux-mode-test--write
           fc-file "/usr/bin/foo -- gen_context(system_u:object_r:foo_t,s0)\n")
          (selinux-mode-test--write
           cil-file
           (concat "(type cil_t)\n"
                   "(allow cil_t cil_t (file (read)))\n"
                   "; cil_t comment\n"))
          (selinux-mode-test--write
           installed-fc
           "/usr/bin/installed -- gen_context(system_u:object_r:installed_t,s0)\n")
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory ref)
               (selinux-mode-cache-directory (expand-file-name "cache/" root))
               (selinux-mode--policy-info-cache (selinux-mode-test--policy-info)))
            (with-current-buffer (find-file-noselect proj-file)
              (setq default-directory proj)
              (selinux-mode)
              ;; Refpolicy fallback for declarations.
              (let ((defs (xref-backend-definitions
                           'selinux-mode-xref "remote_t")))
                (should defs)
                (should (seq-some
                         (lambda (item)
                           (string-match-p
                            "policy\\.te"
                            (xref-file-location-file
                             (xref-item-location item))))
                         defs)))
              ;; Installed .fc fallback.
              (cl-letf (((symbol-function
                          'selinux-mode--installed-context-files)
                         (lambda () (list installed-fc))))
                (let ((defs (xref-backend-definitions
                             'selinux-mode-xref "installed_t")))
                  (should defs)
                  (should (seq-some
                           (lambda (item)
                             (string-match-p
                              "file context"
                              (xref-item-summary item)))
                           defs))))
              ;; require { ... } fallback.
              (let ((defs (xref-backend-definitions
                           'selinux-mode-xref "only_req_t")))
                (should defs)
                (should (seq-some
                         (lambda (item)
                           (string-match-p "require"
                                           (xref-item-summary item)))
                         defs)))
              ;; Unsaved modified buffer references.
              (goto-char (point-max))
              (insert "allow foo_t foo_t:file ref_if;\n")
              (let ((refs (xref-backend-references
                           'selinux-mode-xref "ref_if")))
                (should refs)
                (should (seq-some
                         (lambda (item)
                           (string-match-p "ref_if"
                                           (xref-item-summary item)))
                         refs))))
            ;; .fc type jump finds both context and declaration.
            (with-current-buffer (find-file-noselect fc-file)
              (setq default-directory proj)
              (selinux-mode)
              (let* ((defs (xref-backend-definitions
                            'selinux-mode-xref "foo_t"))
                     (files (mapcar
                             (lambda (item)
                               (xref-file-location-file
                                (xref-item-location item)))
                             defs)))
                (should (seq-some (lambda (f) (string-match-p "foo\\.fc$" f))
                                  files))
                (should (seq-some (lambda (f) (string-match-p "proj\\.te$" f))
                                  files))))
            ;; CIL definitions and references skip `;' comments.
            (with-current-buffer (find-file-noselect cil-file)
              (setq default-directory proj)
              (selinux-mode)
              (let ((defs (xref-backend-definitions
                           'selinux-mode-xref "cil_t")))
                (should defs)
                (should (seq-some
                         (lambda (item)
                           (string-match-p "policy definition"
                                           (xref-item-summary item)))
                         defs)))
              (let ((refs (xref-backend-references
                           'selinux-mode-xref "cil_t")))
                (should (>= (length refs) 2))
                (should-not (seq-some
                             (lambda (item)
                               (string-match-p "comment"
                                               (xref-item-summary item)))
                             refs))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-xref-identifier-at-point ()
  (with-temp-buffer
    (insert "allow foo_t bar_t:file read; # comment_ident\n123 invalid\n")
    (setq buffer-file-name "/tmp/at-point.te")
    (selinux-mode)
    (goto-char (point-min))
    (search-forward "foo_t")
    (goto-char (match-beginning 0))
    (should (equal (selinux-mode--xref-identifier-at-point) "foo_t"))
    (search-forward "# comment_ident")
    (goto-char (match-beginning 0))
    (should-not (selinux-mode--xref-identifier-at-point))
    (goto-char (point-min))
    (search-forward "123")
    (goto-char (match-beginning 0))
    (should-not (selinux-mode--xref-identifier-at-point))
    (search-forward "invalid")
    (should (equal (selinux-mode--xref-identifier-at-point) "invalid")))
  (with-temp-buffer
    (setq buffer-file-name "/tmp/at-point.te")
    (selinux-mode)
    (should-not (selinux-mode--xref-identifier-at-point))))

(ert-deftest selinux-mode-test-xref-attribute-definitions ()
  (let* ((root (make-temp-file "seltest-xrefattr-" t))
         (inc (expand-file-name "include/" root))
         (proj (expand-file-name "proj/" root))
         (defs (expand-file-name "defs.te" proj))
         (template (expand-file-name "template.if" proj))
         (bools (expand-file-name "bools.te" proj)))
    (unwind-protect
        (progn
          (selinux-mode-test--write defs "attribute domain;\n")
          (selinux-mode-test--write
           template
           (concat "template(`foo_template',`\n"
                   "\ttype $1_t, domain;\n"
                   "')\n"))
          (selinux-mode-test--write
           bools "gen_tunable(allow_execheap, false)\n")
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory nil)
               (selinux-mode-cache-directory (expand-file-name "cache/" root))
               (selinux-mode--policy-info-cache (selinux-mode-test--policy-info)))
            (with-current-buffer (find-file-noselect defs)
              (setq default-directory proj)
              (selinux-mode)
              (let ((items (xref-backend-definitions
                            'selinux-mode-xref "domain")))
                (should (= (length items) 1))
                (should (string-match-p
                         "(attribute)"
                         (xref-item-summary (car items))))
                (should (string-match-p
                         "defs\\.te"
                         (xref-file-location-file
                          (xref-item-location (car items))))))
              (let ((items (xref-backend-definitions
                            'selinux-mode-xref "allow_execheap")))
                (should items)
                (should (seq-some
                         (lambda (item)
                           (string-match-p
                            "(gen_tunable)"
                            (xref-item-summary item)))
                         items))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-xref-class-definitions ()
  (let* ((root (make-temp-file "seltest-xrefclass-" t))
         (inc (expand-file-name "include/" root))
         (ref (expand-file-name "refpolicy/" root))
         (flask (expand-file-name "policy/flask/" ref))
         (proj (expand-file-name "proj/" root))
         (te (expand-file-name "proj.te" proj)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           (expand-file-name "security_classes" flask)
           "# classes\nclass file\nclass dir\nclass association\n")
          (selinux-mode-test--write
           (expand-file-name "access_vectors" flask)
           (concat "common file\n{\n\tread\n}\n\n"
                   "class file\ninherits file\n{\n\twrite\n}\n"))
          (selinux-mode-test--write
           te "allow foo_t foo_t:file read;\n")
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory ref)
               (selinux-mode-cache-directory (expand-file-name "cache/" root))
               (selinux-mode--policy-info-cache (selinux-mode-test--policy-info)))
            (with-current-buffer (find-file-noselect te)
              (setq default-directory proj)
              (selinux-mode)
              (let ((items (xref-backend-definitions
                            'selinux-mode-xref "file")))
                (should items)
                (should (seq-some
                         (lambda (item)
                           (string-match-p
                            "security_classes"
                            (xref-file-location-file
                             (xref-item-location item))))
                         items))
                (should (seq-some
                         (lambda (item)
                           (string-match-p
                            "access_vectors"
                            (xref-file-location-file
                             (xref-item-location item))))
                         items))
                (should (cl-every
                         (lambda (item)
                           (string-match-p "policy definition (class)"
                                           (xref-item-summary item)))
                         items)))
              ;; Ambiguous name: permission association exists too, but the
              ;; class declaration must still be found.
              (let ((items (xref-backend-definitions
                            'selinux-mode-xref "association")))
                (should items)
                (should (seq-some
                         (lambda (item)
                           (string-match-p
                            "security_classes"
                            (xref-file-location-file
                             (xref-item-location item))))
                         items))
                (should (cl-every
                         (lambda (item)
                           (string-match-p "policy definition (class)"
                                           (xref-item-summary item)))
                         items))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-eldoc-attribute-skips-local-lookup ()
  (selinux-mode-test--with-env
      ((selinux-mode-include-directory (make-temp-file "seltest-eldoc-attr-" t))
       (selinux-mode-refpolicy-directory nil)
       (selinux-mode-cache-directory (make-temp-file "seltest-eldoc-attr-c-" t))
       (selinux-mode--policy-info-cache (selinux-mode-test--policy-info)))
    (with-temp-buffer
      (insert "typeattribute foo_t domain;\n")
      (setq buffer-file-name "/tmp/eldoc-attr.te")
      (selinux-mode)
      (goto-char (point-min))
      (search-forward "domain")
      (goto-char (match-beginning 0))
      (let ((local-lookup nil))
        (cl-letf (((symbol-function 'selinux-mode--local-type-entry)
                   (lambda (&rest _)
                     (setq local-lookup t)
                     nil))
                  ((symbol-function 'selinux-mode--local-type-fc-regexes)
                   (lambda (&rest _)
                     (setq local-lookup t)
                     nil))
                  ((symbol-function 'selinux-mode--local-types-scope)
                   (lambda (&rest _)
                     (setq local-lookup t)
                     '(nil "/tmp/"))))
          (let ((doc (selinux-mode--eldoc-documentation)))
            (should (string-match-p "attribute domain" doc))
            (should-not local-lookup)))))))

(ert-deftest selinux-mode-test-eldoc-type-skips-all-queries ()
  (selinux-mode-test--with-env
      ((selinux-mode-include-directory (make-temp-file "seltest-eldoc-type-" t))
       (selinux-mode-refpolicy-directory nil)
       (selinux-mode-cache-directory (make-temp-file "seltest-eldoc-type-c-" t))
       (selinux-mode--policy-info-cache (selinux-mode-test--policy-info)))
    (with-temp-buffer
      (setq buffer-file-name "/tmp/eldoc-type.te")
      (insert "allow foo_t foo_t:file read;\n")
      (selinux-mode)
      (goto-char (point-min))
      (search-forward "foo_t")
      (goto-char (match-beginning 0))
      (let ((queries nil))
        (cl-letf (((symbol-function 'selinux-mode--interface-entry)
                   (lambda (&rest _) (setq queries t) nil))
                  ((symbol-function 'selinux-mode--index)
                   (lambda (&rest _) (setq queries t) nil))
                  ((symbol-function 'selinux-mode--policy-info-kind)
                   (lambda (&rest _) (setq queries t) nil))
                  ((symbol-function 'selinux-mode--policy-info)
                   (lambda (&rest _) (setq queries t) nil))
                  ((symbol-function 'selinux-mode--local-type-entry)
                   (lambda (&rest _) (setq queries t) nil))
                  ((symbol-function 'selinux-mode--local-type-declaration)
                   (lambda (&rest _) (setq queries t) nil))
                  ((symbol-function 'selinux-mode--local-type-fc-regexes)
                   (lambda (&rest _) (setq queries t) nil)))
          (should-not (selinux-mode--eldoc-documentation))
          (should-not queries))))))

(ert-deftest selinux-mode-test-kind-cache-and-async-types ()
  (selinux-mode-test--with-env
      ((selinux-mode-include-directory (make-temp-file "seltest-kindcache-" t))
       (selinux-mode-refpolicy-directory nil)
       (selinux-mode-cache-directory (make-temp-file "seltest-kindcache-c-" t))
       (selinux-mode--policy-info-cache (selinux-mode-test--policy-info)))
    (setq selinux-mode--policy-kind-cache nil)
    (let ((calls 0)
          (orig (symbol-function 'selinux-mode--policy-info)))
      (cl-letf (((symbol-function 'selinux-mode--policy-info)
                 (lambda ()
                   (setq calls (1+ calls))
                   (funcall orig))))
        (should (equal (selinux-mode--policy-info-kind "domain")
                       "attribute"))
        (should (= calls 1))
        (should (equal (selinux-mode--policy-info-kind "domain")
                       "attribute"))
        (should (= calls 1))))
    ;; Newly inserted `_t' identifiers are classified asynchronously.
    (setq selinux-mode--pending-type-names nil
          selinux-mode--type-classification-timer nil)
    (unwind-protect
        (with-temp-buffer
          (setq buffer-file-name "/tmp/async-types.te")
          (insert "type existing_t;\n")
          (selinux-mode)
          (setq selinux-mode--policy-kind-cache nil)
          (let ((classified nil))
            (cl-letf (((symbol-function 'selinux-mode--policy-info-kind)
                       (lambda (name)
                         (push name classified)
                         "type")))
              (goto-char (point-max))
              (insert "type new_async_t;\n")
              (should (member "new_async_t"
                              selinux-mode--pending-type-names))
              (should-not classified)
              (should selinux-mode--type-classification-timer)
              (selinux-mode--classify-pending-types)
              (should (member "new_async_t" classified))
              (should-not selinux-mode--pending-type-names)
              (should-not selinux-mode--type-classification-timer))))
      (when selinux-mode--type-classification-timer
        (cancel-timer selinux-mode--type-classification-timer)
        (setq selinux-mode--type-classification-timer nil))
      (setq selinux-mode--pending-type-names nil))))

(ert-deftest selinux-mode-test-boolean-docs-and-files ()
  (let* ((root (make-temp-file "seltest-bool-" t))
         (inc (expand-file-name "include/" root))
         (ref (expand-file-name "refpolicy/" root))
         (proj (expand-file-name "proj/" root))
         (te (expand-file-name "proj.te" proj)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           (expand-file-name "policy/modules/admin/foo.te" ref)
           (concat
            "## <desc>\n"
            "## <p>Determine whether httpd can connect to the network with a very long documentation line that should wrap at seventy-eight columns nicely.</p>\n"
            "## </desc>\n"
            "gen_tunable(httpd_can_network_connect, false)\n"))
          (selinux-mode-test--write
           (expand-file-name "policy/global_tunables" ref)
           (concat "## <desc>\n"
                   "## <p>Global tunable docs for allow_execheap.</p>\n"
                   "## </desc>\n"
                   "gen_tunable(allow_execheap,false)\n"))
          (selinux-mode-test--write
           (expand-file-name "policy/global_booleans" ref)
           (concat "## <desc>\n"
                   "## <p>Global bool docs.</p>\n"
                   "## </desc>\n"
                   "gen_bool(global_secure,false)\n"))
          (selinux-mode-test--write te "type foo_t;\n")
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory ref)
               (selinux-mode-cache-directory (expand-file-name "cache/" root))
               (selinux-mode--policy-info-cache (selinux-mode-test--policy-info)))
            (with-current-buffer (find-file-noselect te)
              (setq default-directory proj)
              (selinux-mode)
              (should (member "allow_execheap"
                              (selinux-mode--local-boolean-names)))
              (should (member "global_secure"
                              (selinux-mode--local-boolean-names)))
              (should (member "httpd_can_network_connect"
                              (selinux-mode--local-boolean-names)))
              (should-not (member "allow_execheap"
                                  (selinux-mode--local-type-names)))
              ;; Completion includes local-only booleans and docs.
              (let ((setup (lambda ()
                             (setq buffer-file-name te)
                             (insert "type foo_t;\n")
                             (selinux-mode))))
                (should (member "global_secure"
                                (selinux-mode-test--capf-matches
                                 " b:global" setup)))
                (should-not (member "allow_execheap"
                                    (selinux-mode-test--capf-matches
                                     " t:allow" setup))))
              (let ((annotation
                     (selinux-mode--capf-annotation
                      "allow_execheap" "boolean"))
                    (doc (selinux-mode-documentation
                          "allow_execheap" "boolean")))
                (should (string-match-p "global_tunables:"
                                        annotation))
                (should (string-match-p "Global tunable docs"
                                        doc))
                (should (string-match-p "gen_tunable(allow_execheap,false)"
                                        doc)))
              ;; Eldoc shows declaration location and docs.
              (let ((doc (selinux-mode-test--eldoc-at
                          "bool allow_execheap false;"
                          "allow_execheap")))
                (should (string-match-p
                         "boolean allow_execheap: declared in"
                         doc))
                (should (string-match-p "global_tunables" doc))
                (should (string-match-p "Global tunable docs" doc)))
              (let ((doc (selinux-mode-test--eldoc-at
                          "bool httpd_can_network_connect false;"
                          "httpd_can_network_connect")))
                (should (string-match-p "foo\\.te" doc))
                (should (string-match-p "Determine whether httpd" doc))
                (dolist (line (split-string doc "\n"))
                  (should (<= (length line) 78))))
              ;; Describe includes boolean declaration and docs.
              (let ((text (with-current-buffer
                              (selinux-mode--describe-symbol-buffer
                               "httpd_can_network_connect")
                            (buffer-string))))
                (should (string-match-p "Kinds: boolean" text))
                (should (string-match-p "boolean" text))
                (should (string-match-p "Determine whether httpd" text)))
              ;; Xref finds global and module boolean declarations.
              (let ((defs (xref-backend-definitions
                           'selinux-mode-xref "allow_execheap")))
                (should defs)
                (should (seq-some
                         (lambda (item)
                           (string-match-p
                            "global_tunables"
                            (xref-file-location-file
                             (xref-item-location item))))
                         defs)))
              (let ((defs (xref-backend-definitions
                           'selinux-mode-xref "global_secure")))
                (should defs)
                (should (seq-some
                         (lambda (item)
                           (string-match-p
                            "global_booleans"
                            (xref-file-location-file
                             (xref-item-location item))))
                         defs))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-consult-kind-narrowing ()
  (let* ((root (make-temp-file "seltest-consult-" t))
         (inc (expand-file-name "include/" root)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           (expand-file-name "inc.if" inc)
           "interface(`inc_if',`\n')\n")
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory nil)
               (selinux-mode-cache-directory
                (expand-file-name "cache/" root))
               (selinux-mode--policy-info-cache
                (selinux-mode-test--policy-info)))
            ;; Prefix + space mappings, with or without the completion
            ;; colon, including long names.
            (should (eq (selinux-mode--consult-narrow-key-for-input "t")
                        ?t))
            (should (eq (selinux-mode--consult-narrow-key-for-input "t:")
                        ?t))
            (should (eq (selinux-mode--consult-narrow-key-for-input "ps")
                        ?P))
            (should (eq (selinux-mode--consult-narrow-key-for-input "cs:")
                        ?C))
            (should (eq (selinux-mode--consult-narrow-key-for-input
                         "interface")
                        ?i))
            (should (eq (selinux-mode--consult-narrow-key-for-input
                         "permission:")
                        ?p))
            (should (eq (selinux-mode--consult-narrow-key-for-input "pc")
                        ?K))
            (should (eq (selinux-mode--consult-narrow-key-for-input "pc:")
                        ?K))
            (should (eq (selinux-mode--consult-narrow-key-for-input
                         "policycap")
                        ?K))
            (should (eq (selinux-mode--consult-narrow-key-for-input "s")
                        ?s))
            (should (eq (selinux-mode--consult-narrow-key-for-input "sid:")
                        ?s))
            (should (equal (cdr (assq ?K
                                      selinux-mode--consult-narrow-keys))
                           "pc: policycap"))
            (should (equal (cdr (assq ?s
                                      selinux-mode--consult-narrow-keys))
                           "s: sid"))
            (should-not (selinux-mode--consult-narrow-key-for-input "foo"))
            ;; Narrowing predicates by kind.
            (let* ((names (selinux-mode--all-symbol-names))
                   (pred (selinux-mode--consult-narrow-predicate names)))
              (let ((consult--narrow nil))
                (should (funcall pred "foo_t"))
                (should (funcall pred "association")))
              (let ((consult--narrow ?t))
                (should (funcall pred "foo_t"))
                (should-not (funcall pred "domain"))
                (should-not (funcall pred "allow_execheap"))
                (should-not (funcall pred "association")))
              (let ((consult--narrow ?i))
                (should (funcall pred "inc_if"))
                (should-not (funcall pred "foo_t")))
              (let ((consult--narrow ?c))
                (should (funcall pred "association"))
                (should (funcall pred "file"))
                (should-not (funcall pred "relabelfrom")))
              (let ((consult--narrow ?p))
                (should (funcall pred "association"))
                (should (funcall pred "relabelfrom"))
                (should-not (funcall pred "file")))
              (let ((consult--narrow ?m))
                (should-not (funcall pred "foo_t"))))
            ;; SPC handler narrows on a kind prefix and inserts a literal
            ;; space otherwise.
            (let ((narrowed nil)
                  (deleted nil)
                  (inserted nil))
              (cl-letf (((symbol-function
                          'minibuffer-contents-no-properties)
                         (lambda () "t"))
                        ((symbol-function 'delete-minibuffer-contents)
                         (lambda () (setq deleted t)))
                        ((symbol-function 'consult-narrow)
                         (lambda (key) (setq narrowed key)))
                        ((symbol-function 'self-insert-command)
                         (lambda (n) (setq inserted n))))
                (selinux-mode--consult-narrow-space)
                (should (eq narrowed ?t))
                (should deleted)
                (should-not inserted)))
            (let ((narrowed nil)
                  (deleted nil)
                  (inserted nil))
              (cl-letf (((symbol-function
                          'minibuffer-contents-no-properties)
                         (lambda () "foo"))
                        ((symbol-function 'delete-minibuffer-contents)
                         (lambda () (setq deleted t)))
                        ((symbol-function 'consult-narrow)
                         (lambda (key) (setq narrowed key)))
                        ((symbol-function 'self-insert-command)
                         (lambda (n) (setq inserted n))))
                (selinux-mode--consult-narrow-space)
                (should-not narrowed)
                (should-not deleted)
                (should (equal inserted 1))))
            ;; xref prompt uses Consult narrowing when prompted.
            (with-temp-buffer
              (setq buffer-file-name (expand-file-name "x.te" root))
              (insert "foo_t")
              (selinux-mode)
              (let ((called nil))
                (cl-letf
                    (((symbol-function
                       'selinux-mode--consult-available-p)
                      (lambda () t))
                     ((symbol-function
                       'selinux-mode--xref-prompt-requested-p)
                      (lambda () t))
                     ((symbol-function
                       'selinux-mode--consult-read-xref-identifier)
                      (lambda (prompt def)
                        (setq called (list prompt def))
                        "foo_t")))
                  (should
                   (equal
                    (selinux-mode--xref-read-identifier
                     (lambda (&rest _) (error "fallback"))
                     "Find definitions of: ")
                    "foo_t"))
                  (should called))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-find-definition-command ()
  (selinux-mode-test--with-env
      ((selinux-mode-include-directory (make-temp-file "seltest-find-" t))
       (selinux-mode-refpolicy-directory nil)
       (selinux-mode-cache-directory
        (make-temp-file "seltest-find-cache-" t))
       (selinux-mode--policy-info-cache (selinux-mode-test--policy-info)))
    ;; Consult path: always prompt with all candidates and no default.
    (let ((reader-args nil)
          (found nil))
      (cl-letf (((symbol-function 'selinux-mode--consult-available-p)
                 (lambda () t))
                ((symbol-function 'selinux-mode--consult-read-xref-identifier)
                 (lambda (prompt &optional default)
                   (setq reader-args (list prompt default))
                   "foo_t"))
                ((symbol-function 'xref-find-definitions)
                 (lambda (identifier)
                   (setq found identifier))))
        (selinux-mode-find-definition)
        (should (equal found "foo_t"))
        (should (equal reader-args '("Find definitions of: " nil)))))
    ;; Non-Consult fallback path.
    (let ((found nil))
      (cl-letf (((symbol-function 'selinux-mode--consult-available-p)
                 (lambda () nil))
                ((symbol-function 'completing-read)
                 (lambda (&rest _) "domain"))
                ((symbol-function 'xref-find-definitions)
                 (lambda (identifier)
                   (setq found identifier))))
        (selinux-mode-find-definition)
        (should (equal found "domain"))))))

(ert-deftest selinux-mode-test-refpolicy-declaration-cache-persistence ()
  (let* ((root (make-temp-file "seltest-refcache-" t))
         (ref (expand-file-name "refpolicy/" root))
         (cache-dir (expand-file-name "cache/" root))
         (te (expand-file-name "policy/modules/foo.te" ref)))
    (unwind-protect
        (progn
          (selinux-mode-test--write te "type persisted_t;\n")
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory (expand-file-name "inc/" root))
               (selinux-mode-refpolicy-directory ref)
               (selinux-mode-cache-directory cache-dir)
               (selinux-mode--policy-info-cache
                (selinux-mode-test--policy-info)))
            ;; First build writes the persistent cache.
            (let ((table (selinux-mode--refpolicy-types-table)))
              (should (gethash "persisted_t" table))
              (should (file-exists-p
                       (selinux-mode--refpolicy-declarations-cache-file))))
            ;; Next session reads the persisted cache without reparsing.
            (setq selinux-mode--refpolicy-types-cache nil)
            (let ((parse-calls 0))
              (cl-letf
                  (((symbol-function 'selinux-mode--local-type-parse-key)
                    (lambda (_key)
                      (setq parse-calls (1+ parse-calls))
                      nil)))
                (let ((table (selinux-mode--refpolicy-types-table)))
                  (should (gethash "persisted_t" table))
                  (should (zerop parse-calls)))))
            ;; External file change invalidates and reparses only that file,
            ;; then updates the persisted cache.
            (selinux-mode-test--write te "type changed_t;\n")
            (setq selinux-mode--refpolicy-types-cache nil)
            (let ((parse-calls 0))
              (cl-letf
                  (((symbol-function 'selinux-mode--local-type-parse-key)
                    (let ((orig (symbol-function
                                 'selinux-mode--local-type-parse-key)))
                      (lambda (key)
                        (setq parse-calls (1+ parse-calls))
                        (funcall orig key)))))
                (let ((table (selinux-mode--refpolicy-types-table)))
                  (should (gethash "changed_t" table))
                  (should-not (gethash "persisted_t" table))
                  (should (= parse-calls 1)))))
            (setq selinux-mode--refpolicy-types-cache nil)
            (let ((parse-calls 0))
              (cl-letf
                  (((symbol-function 'selinux-mode--local-type-parse-key)
                    (lambda (_key)
                      (setq parse-calls (1+ parse-calls))
                      nil)))
                (let ((table (selinux-mode--refpolicy-types-table)))
                  (should (gethash "changed_t" table))
                  (should (zerop parse-calls)))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-completion-candidate-cache-invalidation ()
  (let* ((root (make-temp-file "seltest-candcache-" t))
         (inc (expand-file-name "include/" root))
         (proj (expand-file-name "proj/" root))
         (file (expand-file-name "proj.te" proj)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           (expand-file-name "foo.if" inc)
           "interface(`foo_if',`\n')\n")
          (selinux-mode-test--write file "type original_t;\n")
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory nil)
               (selinux-mode-cache-directory (expand-file-name "cache/" root))
               (selinux-mode--policy-info-cache
                (selinux-mode-test--policy-info)))
            (with-temp-buffer
              (setq buffer-file-name file
                    default-directory proj)
              (insert "type original_t;\n")
              (selinux-mode)
              (goto-char (point-max))
              (let ((first
                     (selinux-mode--completion-candidate-names "type")))
                (should (member "original_t" first))
                (should selinux-mode--completion-candidate-cache)
                ;; Repeated lookup is served from the candidate cache.
                (let ((second
                       (selinux-mode--completion-candidate-names "type")))
                  (should (eq first second))))
              ;; An unsaved new declaration invalidates the cached list.
              (goto-char (point-min))
              (insert "type edited_new_t;\n")
              (let ((edited
                     (selinux-mode--completion-candidate-names "type")))
                (should (member "edited_new_t" edited))
                (should (member "original_t" edited)))
              ;; A cache miss falls back to recomputing candidates.
              (setq selinux-mode--completion-candidate-cache nil)
              (let ((miss (selinux-mode--completion-candidate-names "type")))
                (should (member "edited_new_t" miss))
                (should selinux-mode--completion-candidate-cache))
              ;; Renaming a declaration with the same table count must also
              ;; invalidate the candidate cache.
              (goto-char (point-min))
              (search-forward "original_t")
              (replace-match "renamed_t")
              (let ((renamed
                     (selinux-mode--completion-candidate-names "type")))
                (should (member "renamed_t" renamed))
                (should (member "edited_new_t" renamed))
                (should-not (member "original_t" renamed))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-cache-write-locking-and-unique-temps ()
  (let* ((root (make-temp-file "seltest-cachelock-" t))
         (cache-dir (expand-file-name "cache/" root))
         (file (expand-file-name "test-cache.json" cache-dir))
         (seen nil))
    (unwind-protect
        (progn
          (should (selinux-mode--write-cache-file-atomic
                   file
                   (lambda (tmp)
                     (push tmp seen)
                     (with-temp-file tmp (insert "first")))))
          (should (selinux-mode--write-cache-file-atomic
                   file
                   (lambda (tmp)
                     (push tmp seen)
                     (with-temp-file tmp (insert "second")))))
          (should (= (length seen) 2))
          (should-not (equal (nth 0 seen) (nth 1 seen)))
          (should (equal (with-temp-buffer
                           (insert-file-contents file)
                           (buffer-string))
                         "second"))
          (should-not (directory-files cache-dir nil "\\.tmp-\\|\\.lock\\'"))
          ;; A live lock blocks a write, preserves the old file, leaves the
          ;; foreign lock, and cleans up the unique temp file.
          (let ((lock (concat file ".lock"))
                (selinux-mode--cache-lock-timeout 0.05)
                (selinux-mode--cache-lock-stale-seconds 60))
            (with-temp-file lock (insert "busy\n"))
            (should-not
             (selinux-mode--write-cache-file-atomic
              file
              (lambda (tmp)
                (with-temp-file tmp (insert "blocked")))))
            (should (equal (with-temp-buffer
                             (insert-file-contents file)
                             (buffer-string))
                           "second"))
            (should (file-exists-p lock))
            (should-not (directory-files cache-dir nil "\\.tmp-"))
            ;; A stale lock is removed and the write proceeds.
            (let ((selinux-mode--cache-lock-stale-seconds -1))
              (should (selinux-mode--write-cache-file-atomic
                       file
                       (lambda (tmp)
                         (with-temp-file tmp (insert "third"))))))
            (should (equal (with-temp-buffer
                             (insert-file-contents file)
                             (buffer-string))
                           "third"))
            (should-not (file-exists-p lock)))
          ;; Public cache writers use the same atomic path and clean up.
          (let ((selinux-mode-cache-directory cache-dir))
            (selinux-mode--write-policy-info-cache
             (list :version 2
                   :types nil :attributes nil :roles nil :users nil
                   :booleans nil :classes nil :permissions nil
                   :permission-classes nil :permission-owners nil
                   :policy-file "/tmp/policy"
                   :program "seinfo"
                   :fingerprint nil))
            (should (file-readable-p
                     (expand-file-name "seinfo-cache.json" cache-dir)))
            (should-not
             (directory-files cache-dir nil "\\.tmp-\\|\\.lock\\'"))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-cache-json-validation ()
  (let* ((root (make-temp-file "seltest-cachejson-" t))
         (cache-dir (expand-file-name "cache/" root))
         (inc (expand-file-name "inc/" root))
         (policy (expand-file-name "policy" root))
         (seinfo-file (expand-file-name "seinfo-cache.json" cache-dir))
         (index-file (expand-file-name "index-cache.json" cache-dir))
         (ref-file
          (expand-file-name "refpolicy-declarations-cache.json" cache-dir))
         (dirs (list inc)))
    (unwind-protect
        (progn
          (make-directory cache-dir t)
          (selinux-mode-test--write policy "policy data\n")
          (selinux-mode-test--write
           (expand-file-name "x.te" inc) "type x_t;\n")
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory nil)
               (selinux-mode-cache-directory cache-dir)
               (selinux-mode--policy-info-cache
                (selinux-mode-test--policy-info)))
            (let* ((fingerprint
                    (selinux-mode--policy-info-fingerprint policy))
                   (valid-data
                    (list :version 2
                          :program selinux-mode-seinfo-program
                          :policy-file policy
                          :fingerprint fingerprint
                          :types (list "type_é_t")
                          :attributes nil :roles nil :users nil
                          :booleans nil :classes nil :permissions nil
                          :permission-classes (list (list "read" "file" "dir"))
                          :permission-owners (list (list "read" "class file"))))
                   (valid-object
                    (selinux-mode--cache-json-encode-policy-info valid-data)))
              ;; Valid payload round-trips through the real writer and reader.
              (selinux-mode--write-policy-info-cache valid-data)
              (let ((read-result (selinux-mode--read-policy-info-cache)))
                (should read-result)
                (should (car read-result))
                (should (equal (cdr read-result) valid-data)))
              ;; Long flat lists round-trip too.
              (let ((long-data
                     (plist-put (copy-sequence valid-data)
                                :types
                                (mapcar (lambda (n) (format "t%d_t" n))
                                        (number-sequence 1 200)))))
                (selinux-mode--write-policy-info-cache long-data)
                (let ((read-result (selinux-mode--read-policy-info-cache)))
                  (should read-result)
                  (should (car read-result))
                  (should (equal (cdr read-result) long-data))))
              ;; Invalid JSON syntax / Lisp reader forms are rejected and not
              ;; evaluated.
              (selinux-mode-test--write seinfo-file "not valid json (")
              (should-not (selinux-mode--read-policy-info-cache))
              (selinux-mode-test--write
               seinfo-file "(setq selinux-mode-test-cache-eval-pwned t)\n")
              (should-not (selinux-mode--read-policy-info-cache))
              (should-not (boundp 'selinux-mode-test-cache-eval-pwned))
              (selinux-mode-test--write
               seinfo-file "#1=(:version 2 . #1#)\n")
              (should-not (selinux-mode--read-policy-info-cache))
              (selinux-mode-test--write
               seinfo-file "#s(hash-table data (:version 2))\n")
              (should-not (selinux-mode--read-policy-info-cache))
              ;; Trailing JSON data is rejected.
              (selinux-mode-test--write-json seinfo-file valid-object)
              (let ((valid-json
                     (with-temp-buffer
                       (insert-file-contents seinfo-file)
                       (buffer-string))))
                (selinux-mode-test--write
                 seinfo-file (concat valid-json "\n{\"extra\": 1}\n")))
              (should-not (selinux-mode--read-policy-info-cache))
              ;; Non-object top-level JSON is rejected.
              (dolist (text '("[]" "\"string\"" "null" "42"))
                (selinux-mode-test--write seinfo-file text)
                (should-not (selinux-mode--read-policy-info-cache)))
              ;; Wrong field types, wrong kind, missing keys, extra keys.
              (let ((bad (copy-hash-table valid-object)))
                (puthash "types" 42 bad)
                (selinux-mode-test--write-json seinfo-file bad)
                (should-not (selinux-mode--read-policy-info-cache)))
              (let ((bad (copy-hash-table valid-object)))
                (puthash "types" (vector 42) bad)
                (selinux-mode-test--write-json seinfo-file bad)
                (should-not (selinux-mode--read-policy-info-cache)))
              (let ((bad (copy-hash-table valid-object)))
                (puthash "kind" "index" bad)
                (selinux-mode-test--write-json seinfo-file bad)
                (should-not (selinux-mode--read-policy-info-cache)))
              (let ((bad (copy-hash-table valid-object)))
                (remhash "permissions" bad)
                (selinux-mode-test--write-json seinfo-file bad)
                (should-not (selinux-mode--read-policy-info-cache)))
              (let ((evil "selinux-mode-test-cache-evil-symbol"))
                (should-not (intern-soft evil))
                (let ((bad (copy-hash-table valid-object)))
                  (puthash evil 1 bad)
                  (selinux-mode-test--write-json seinfo-file bad)
                  (should-not (selinux-mode--read-policy-info-cache))
                  (should-not (intern-soft evil))))
              (let ((bad (copy-hash-table valid-object)))
                (puthash "fingerprint" "not-a-pair" bad)
                (selinux-mode-test--write-json seinfo-file bad)
                (should-not (selinux-mode--read-policy-info-cache)))
              (let ((bad (copy-hash-table valid-object)))
                (puthash "permission-classes" (vector (vector)) bad)
                (selinux-mode-test--write-json seinfo-file bad)
                (should-not (selinux-mode--read-policy-info-cache)))
              ;; File/string limits are enforced.
              (selinux-mode-test--write-json seinfo-file valid-object)
              (let ((selinux-mode--cache-max-file-size 1))
                (should-not (selinux-mode--read-policy-info-cache)))
              (let ((selinux-mode--cache-max-string-length 2))
                (should-not (selinux-mode--read-policy-info-cache)))
              ;; Unknown/mistyped JSON keys in index/refpolicy caches.
              (let ((bad-index (make-hash-table :test #'equal)))
                (puthash "kind" "index" bad-index)
                (puthash "version" 9 bad-index)
                (puthash "directories" (vconcat dirs) bad-index)
                (puthash "files"
                         (selinux-mode--cache-json-encode-file-fingerprints
                          (selinux-mode--directory-fingerprint dirs))
                         bad-index)
                (puthash "entries"
                         (vector (vector "only" "two"))
                         bad-index)
                (selinux-mode-test--write-json index-file bad-index)
                (should-not (selinux-mode--read-index-cache dirs))
                (selinux-mode-test--write-json index-file valid-object)
                (should-not (selinux-mode--read-index-cache dirs)))
              (let ((bad-ref (make-hash-table :test #'equal)))
                (puthash "kind" "refpolicy" bad-ref)
                (puthash "version" 3 bad-ref)
                (puthash "directories" (vconcat dirs) bad-ref)
                (puthash "files"
                         (vector (expand-file-name "x.te" inc))
                         bad-ref)
                (puthash "tokens" (vector (vector 42 nil)) bad-ref)
                (puthash "entries" (vector) bad-ref)
                (selinux-mode-test--write-json ref-file bad-ref)
                (should-not
                 (selinux-mode--read-refpolicy-declarations-cache dirs))
                (selinux-mode-test--write ref-file "#1=(:version 3 . #1#)\n")
                (should-not
                 (selinux-mode--read-refpolicy-declarations-cache dirs)))
              ;; Valid index/refpolicy caches still decode.
              (let ((index-payload
                     (selinux-mode--index-cache-payload
                      dirs (make-hash-table :test #'equal))))
                (selinux-mode-test--write-json
                 index-file
                 (selinux-mode--cache-json-encode-index index-payload))
                (should (hash-table-p (selinux-mode--read-index-cache dirs))))
              (let ((ref-payload
                     (list :version 3
                           :directories dirs
                           :files (list (expand-file-name "x.te" inc))
                           :tokens nil
                           :entries nil)))
                (selinux-mode-test--write-json
                 ref-file
                 (selinux-mode--cache-json-encode-refpolicy ref-payload))
                (should (selinux-mode--read-refpolicy-declarations-cache
                         dirs))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-refpolicy-background-validation-chunks ()
  (let* ((root (make-temp-file "seltest-bgval-" t))
         (ref (expand-file-name "refpolicy/" root))
         (cache-dir (expand-file-name "cache/" root))
         (f1 (expand-file-name "policy/modules/foo.te" ref))
         (f2 (expand-file-name "policy/modules/bar.te" ref)))
    (unwind-protect
        (progn
          (selinux-mode-test--write f1 "type bg_one_t;\n")
          (selinux-mode-test--write f2 "type bg_two_t;\n")
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory (expand-file-name "inc/" root))
               (selinux-mode-refpolicy-directory ref)
               (selinux-mode-cache-directory cache-dir)
               (selinux-mode--policy-info-cache
                (selinux-mode-test--policy-info)))
            (should (gethash "bg_one_t"
                             (selinux-mode--refpolicy-types-table)))
            ;; Make an external change and force the background check.
            (selinux-mode-test--write
             f1 "type bg_one_t;\ntype bg_external_t;\n")
            (plist-put selinux-mode--refpolicy-types-cache :last-check 0)
            (let ((selinux-mode-external-change-check-interval 0)
                  (selinux-mode--background-step-budget 0)
                  (noninteractive nil)
                  (scheduled nil))
              (cl-letf (((symbol-function 'run-with-idle-timer)
                         (lambda (_delay _repeat function &rest _args)
                           (push function scheduled)
                           nil)))
                (selinux-mode--schedule-refpolicy-refresh)
                (should (eq (car scheduled)
                            #'selinux-mode--refresh-refpolicy-idle))
                (setq selinux-mode--refpolicy-check-timer nil)
                (selinux-mode--refresh-refpolicy-idle)
                (should selinux-mode--refpolicy-validate-state)
                (should (eq (car scheduled)
                            #'selinux-mode--refpolicy-validate-step))
                (let ((steps 0))
                  (while (and selinux-mode--refpolicy-validate-state
                              (< steps 20))
                    (setq steps (1+ steps))
                    (selinux-mode--refpolicy-validate-step))
                  (should (= steps 2))
                  (should (>= (cl-count-if
                               (lambda (function)
                                 (eq function
                                     #'selinux-mode--refpolicy-validate-step))
                               scheduled)
                              2)))
                (let ((cache selinux-mode--refpolicy-types-cache))
                  (should-not (plist-get cache :dirty))
                  (should-not (plist-get cache :changed))
                  (should (gethash "bg_external_t"
                                   (plist-get cache :table))))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-missing-policy-data-download-offer ()
  (let* ((root (make-temp-file "seltest-dloffer-" t))
         (ref (expand-file-name "refpolicy/" root))
         (cache-dir (expand-file-name "cache/" root)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           (expand-file-name "policy/modules/kernel/kernel.te" ref)
           "type downloaded_t;\n")
          ;; Offer when no configured data exists, and only once per session.
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory nil)
               (selinux-mode-refpolicy-directory nil)
               (selinux-mode-cache-directory cache-dir)
               (selinux-mode--policy-info-cache
                (selinux-mode-test--policy-info)))
            (cl-letf (((symbol-function 'selinux-mode--installed-context-files)
                       (lambda () nil)))
              (should-not (selinux-mode--policy-data-available-p))
              (let ((noninteractive nil)
                    (selinux-mode--refpolicy-download-prompted nil)
                    (offers 0)
                    (downloads 0))
                (cl-letf
                    (((symbol-function 'yes-or-no-p)
                      (lambda (_prompt)
                        (setq offers (1+ offers))
                        t))
                     ((symbol-function 'call-interactively)
                      (lambda (function &rest _args)
                        (when (eq function
                                  #'selinux-mode-download-refpolicy)
                          (setq downloads (1+ downloads))))))
                  (selinux-mode--maybe-offer-refpolicy-download)
                  (should (= offers 1))
                  (should (= downloads 1))
                  (should selinux-mode--refpolicy-download-prompted)
                  (selinux-mode--maybe-offer-refpolicy-download)
                  (should (= offers 1))
                  (should (= downloads 1)))))
            ;; Include-only data still offers refpolicy download because
            ;; refpolicy is recommended for full source-derived policy info.
            (selinux-mode-test--write
             (expand-file-name "foo.if" (expand-file-name "include/" root))
             "interface(`foo_if',`\n')\n")
            (selinux-mode-test--with-env
                ((selinux-mode-include-directory
                  (expand-file-name "include/" root))
                 (selinux-mode-refpolicy-directory nil)
                 (selinux-mode-cache-directory cache-dir)
                 (selinux-mode--policy-info-cache
                  (selinux-mode-test--policy-info)))
              (cl-letf (((symbol-function 'selinux-mode--installed-context-files)
                         (lambda () nil)))
                (should (selinux-mode--policy-data-available-p))
                (should-not (selinux-mode--refpolicy-source-available-p))
                (let ((noninteractive nil)
                      (selinux-mode--refpolicy-download-prompted nil)
                      (offers 0)
                      (downloads 0)
                      (prompt-text nil))
                  (cl-letf
                      (((symbol-function 'yes-or-no-p)
                        (lambda (prompt)
                          (setq prompt-text prompt
                                offers (1+ offers))
                          t))
                       ((symbol-function 'call-interactively)
                        (lambda (function &rest _args)
                          (when (eq function
                                    #'selinux-mode-download-refpolicy)
                            (setq downloads (1+ downloads))))))
                    (selinux-mode--maybe-offer-refpolicy-download)
                    (should (= offers 1))
                    (should (= downloads 1))
                    (should (string-match-p "recommended" prompt-text))
                    (should selinux-mode--refpolicy-download-prompted)))))
            ;; Configuring a downloaded tree sets both directories when no
            ;; include tree exists, and makes policy data available.
            (let ((load-index-called nil)
                  (start-index-called nil)
                  (post-called 0)
                  (scheduled nil))
              (cl-letf
                  (((symbol-function 'selinux-mode--load-index-sync)
                    (lambda (directories)
                      (setq load-index-called directories)
                      (make-hash-table :test #'equal)))
                   ((symbol-function 'selinux-mode--start-index-build)
                    (lambda (directories)
                      (setq start-index-called directories)))
                   ((symbol-function 'selinux-mode--post-source-change)
                    (lambda () (setq post-called (1+ post-called))))
                   ((symbol-function 'run-with-idle-timer)
                    (lambda (_delay _repeat function &rest _args)
                      (push function scheduled)
                      nil)))
                (with-temp-buffer
                  (let ((custom-file nil)
                        (noninteractive nil)
                        (selinux-mode-async-load t))
                    (selinux-mode--configure-downloaded-refpolicy ref))
                  (should-not load-index-called)
                  (should start-index-called)
                  (should (eq (car scheduled)
                              #'selinux-mode--post-source-change))
                  (should (equal (expand-file-name
                                  selinux-mode-refpolicy-directory)
                                 (directory-file-name
                                  (expand-file-name ref))))
                  (should (equal (expand-file-name
                                  selinux-mode-include-directory)
                                 (directory-file-name
                                  (expand-file-name ref))))
                  (should (member (directory-file-name
                                   (expand-file-name ref))
                                  (selinux-mode--refpolicy-directories)))
                  (should (file-exists-p
                           (selinux-mode--saved-refpolicy-directory-file)))
                  (should (equal (expand-file-name
                                  (selinux-mode--default-refpolicy-directory))
                                 (directory-file-name
                                  (expand-file-name ref))))
                  (should (selinux-mode--policy-data-available-p))))
              ;; The post-source-change callback is safe to run synchronously
              ;; in noninteractive usage and after download.
              (with-temp-buffer
                (cl-letf
                    (((symbol-function 'selinux-mode--load-index-sync)
                      (lambda (directories)
                        (setq load-index-called directories)
                        (make-hash-table :test #'equal))))
                  (let ((custom-file nil)
                        (noninteractive t)
                        (selinux-mode-async-load nil)
                        (selinux-mode-use-seinfo nil))
                    (selinux-mode--configure-downloaded-refpolicy ref)))
                (should (equal load-index-called
                               (list (directory-file-name
                                      (expand-file-name ref)))))
                (should (selinux-mode--policy-data-available-p))
                (let ((noninteractive nil)
                      (selinux-mode--refpolicy-download-prompted nil)
                      (offered nil))
                  (cl-letf (((symbol-function 'yes-or-no-p)
                             (lambda (_prompt)
                               (setq offered t)
                               nil)))
                    (selinux-mode--maybe-offer-refpolicy-download)
                    (should-not offered)))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-download-cleanup-on-failure ()
  (let* ((root (make-temp-file "seltest-dlcleanup-" t))
         (target (expand-file-name "downloaded/" root)))
    (unwind-protect
        (let ((custom-file nil)
              (sentinel nil)
              (proc-buffer nil))
          (cl-letf
              (((symbol-function 'executable-find)
                (lambda (_program) "/bin/git"))
               ((symbol-function 'make-process)
                (lambda (&rest arguments)
                  (setq sentinel (plist-get arguments :sentinel)
                        proc-buffer
                        (plist-get arguments :buffer))
                  'fake-process))
               ((symbol-function 'process-status)
                (lambda (_process) 'exit))
               ((symbol-function 'process-exit-status)
                (lambda (_process) 1))
               ((symbol-function 'process-buffer)
                (lambda (_process) proc-buffer)))
            ;; Target did not exist: failed clone's partial tree is removed.
            (selinux-mode-download-refpolicy target)
            (should sentinel)
            (make-directory target t)
            (with-temp-file (expand-file-name "partial" target)
              (insert "partial"))
            (funcall sentinel 'fake-process "finished\n")
            (should-not (file-exists-p target))
            ;; Pre-existing empty target is restored to an empty directory.
            (make-directory target t)
            (selinux-mode-download-refpolicy target)
            (make-directory target t)
            (with-temp-file (expand-file-name "partial" target)
              (insert "partial"))
            (funcall sentinel 'fake-process "finished\n")
            (should (file-directory-p target))
            (should-not (directory-files target nil "[^.]"))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-source-policy-info-fallback ()
  (let* ((root (make-temp-file "seltest-srcinfo-" t))
         (ref (expand-file-name "refpolicy/" root))
         (inc (expand-file-name "include/" root))
         (cache-dir (expand-file-name "cache/" root)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           (expand-file-name "policy/flask/security_classes" ref)
           "class file\nclass dir\n")
          (selinux-mode-test--write
           (expand-file-name "policy/flask/access_vectors" ref)
           (concat "common file\n{\n\tread\n\twrite\n}\n"
                   "class file\ninherits file\n{\n\texecute\n}\n"
                   "class dir\ninherits file\n{\n\tsearch\n}\n"))
          (selinux-mode-test--write
           (expand-file-name "policy/modules/kernel/kernel.te" ref)
           (concat "attribute src_attr;\n"
                   "type src_t, src_attr;\n"
                   "role src_r;\n"
                   "gen_user(src_u, , src_r, s0, s0)\n"
                   "bool src_bool;\n"
                   "gen_require(`\n"
                   "\tattribute req_attr;\n"
                   "\trole req_r;\n"
                   "\ttype req_t;\n"
                   "')\n"))
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory ref)
               (selinux-mode-cache-directory cache-dir)
               (selinux-mode-use-seinfo nil))
            ;; FLASK classes/permissions are available immediately from
            ;; refpolicy source, before the declaration cache warms.
            (let ((info (selinux-mode--policy-info)))
              (should (eq selinux-mode--policy-info-source 'source))
              (should (gethash "file" (plist-get info :classes)))
              (should (gethash "dir" (plist-get info :classes)))
              (should (gethash "read" (plist-get info :permissions)))
              (should (equal (selinux-mode--permission-classes "read")
                             '("dir" "file")))
              (should (member "common file"
                              (selinux-mode--permission-owners "read"))))
            (setq selinux-mode--completion-candidate-cache
                  '((stale . stale)))
            ;; Warming the declaration cache updates source policy info and
            ;; invalidates stale completion candidates.
            (selinux-mode--refpolicy-types-table)
            (should-not selinux-mode--completion-candidate-cache)
            (let ((info (selinux-mode--policy-info)))
              (should (eq selinux-mode--policy-info-source 'source))
              (should (gethash "src_attr" (plist-get info :attributes)))
              (should (gethash "src_r" (plist-get info :roles)))
              (should (gethash "src_u" (plist-get info :users)))
              (should (gethash "src_t" (plist-get info :types)))
              ;; A name used as an attribute in `type src_t, src_attr;'
              ;; should not also be classified as a type.
              (should-not (gethash "src_attr" (plist-get info :types)))
              (should (gethash "src_bool" (plist-get info :booleans)))
              ;; Required-only declarations are not treated as definitions.
              (should-not (gethash "req_attr"
                                   (plist-get info :attributes)))
              (should-not (gethash "req_r" (plist-get info :roles)))
              (should-not (gethash "req_t" (plist-get info :types))))
            ;; The expanded declaration entries persist in the version 2
            ;; disk cache across a simulated restart.
            (setq selinux-mode--refpolicy-types-cache nil
                  selinux-mode--policy-info-cache :unset
                  selinux-mode--policy-info-source nil)
            (selinux-mode--policy-info)
            (selinux-mode--refpolicy-types-table)
            (let ((info (selinux-mode--policy-info)))
              (should (eq selinux-mode--policy-info-source 'source))
              (should (gethash "src_attr" (plist-get info :attributes)))
              (should (gethash "src_r" (plist-get info :roles)))
              (should (gethash "src_u" (plist-get info :users)))
              (should (gethash "src_t" (plist-get info :types))))
            (with-temp-buffer
              (setq default-directory root)
              (should (member "src_attr"
                              (selinux-mode--completion-candidate-names
                               "attribute")))
              (should (member "src_r"
                              (selinux-mode--completion-candidate-names
                               "role")))
              (should (member "src_u"
                              (selinux-mode--completion-candidate-names
                               "user")))
              (should (member "src_t"
                              (selinux-mode--completion-candidate-names
                               "type")))
              (should-not (member "src_attr"
                                  (selinux-mode--completion-candidate-names
                                   "type")))
              (should (member "file"
                              (selinux-mode--completion-candidate-names
                               "class")))
              (should (member "read"
                              (selinux-mode--completion-candidate-names
                               "permission")))
              (should (eq (selinux-mode--face-for-name "file")
                          'selinux-mode-class-face))
              (should (eq (selinux-mode--face-for-name "read")
                          'selinux-mode-permission-face))
              (should (eq (selinux-mode--face-for-name "src_attr")
                          'selinux-mode-attribute-face))
              (should (eq (selinux-mode--face-for-name "src_r")
                          'selinux-mode-role-face)))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-source-policy-info-cil-declarations ()
  (let* ((root (make-temp-file "seltest-srcinfo-cil-" t))
         (ref (expand-file-name "refpolicy/" root))
         (inc (expand-file-name "include/" root))
         (cache-dir (expand-file-name "cache/" root)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           (expand-file-name "policy/modules/foo.cil" ref)
           (concat "(type cil_t)\n"
                   "(typealias cil_alias_t)\n"
                   "(attribute cil_attr)\n"
                   "(role cil_r)\n"
                   "(user cil_u)\n"
                   "(boolean cil_bool)\n"
                   "(tunable cil_tune)\n"))
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory ref)
               (selinux-mode-cache-directory cache-dir)
               (selinux-mode-use-seinfo nil))
            (selinux-mode--policy-info)
            (selinux-mode--refpolicy-types-table)
            (let ((info (selinux-mode--policy-info)))
              (should (eq selinux-mode--policy-info-source 'source))
              (should (gethash "cil_t" (plist-get info :types)))
              (should (gethash "cil_alias_t" (plist-get info :types)))
              (should (gethash "cil_attr" (plist-get info :attributes)))
              (should (gethash "cil_r" (plist-get info :roles)))
              (should (gethash "cil_u" (plist-get info :users)))
              (should (gethash "cil_bool" (plist-get info :booleans)))
              (should (gethash "cil_tune" (plist-get info :booleans))))
            (with-temp-buffer
              (setq default-directory root)
              (should (member "cil_attr"
                              (selinux-mode--completion-candidate-names
                               "attribute")))
              (should (member "cil_r"
                              (selinux-mode--completion-candidate-names
                               "role")))
              (should (member "cil_u"
                              (selinux-mode--completion-candidate-names
                               "user")))
              (should (member "cil_t"
                              (selinux-mode--completion-candidate-names
                               "type")))
              (should (member "cil_bool"
                              (selinux-mode--completion-candidate-names
                               "boolean"))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-source-policy-info-without-refpolicy ()
  (let* ((root (make-temp-file "seltest-srcinfo-local-" t))
         (proj (expand-file-name "proj/" root))
         (inc (expand-file-name "include/" root))
         (file (expand-file-name "local.te" proj)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           file
           (concat "attribute local_attr;\n"
                   "type local_t, local_attr;\n"
                   "role local_r;\n"
                   "user local_u roles local_r;\n"
                   "bool local_bool;\n"))
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory nil)
               (selinux-mode-cache-directory (expand-file-name "cache/" root))
               (selinux-mode-use-seinfo nil))
            (with-temp-buffer
              (setq buffer-file-name file
                    default-directory proj)
              (insert-file-contents file)
              (selinux-mode)
              (let ((info (selinux-mode--policy-info)))
                (should (eq selinux-mode--policy-info-source 'source))
                ;; No refpolicy/flask source is present.
                (should (zerop (hash-table-count
                                (plist-get info :classes)))))
              (dolist (entry '(("attribute" "local_attr")
                               ("role" "local_r")
                               ("user" "local_u")
                               ("type" "local_t")
                               ("boolean" "local_bool")))
                (let ((kind (car entry))
                      (name (cadr entry)))
                  (should (member name
                                  (selinux-mode--completion-candidate-names
                                   kind)))))
              (let ((doc (selinux-mode--doc-buffer "local_r" "role")))
                (unwind-protect
                    (with-current-buffer doc
                      (should (string-match-p "role local_r" (buffer-string))))
                  (when (buffer-live-p doc)
                    (kill-buffer doc)))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-source-policy-info-fallback-triggers ()
  (let* ((root (make-temp-file "seltest-srcinfo-trigger-" t))
         (ref (expand-file-name "refpolicy/" root))
         (inc (expand-file-name "include/" root))
         (cache-dir (expand-file-name "cache/" root)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           (expand-file-name "policy/flask/security_classes" ref)
           "class file\n")
          (selinux-mode-test--write
           (expand-file-name "policy/flask/access_vectors" ref)
           "class file\n{\n\tread\n}\n")
          ;; Use-seinfo is t, but the seinfo executable is absent.
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory ref)
               (selinux-mode-cache-directory cache-dir)
               (selinux-mode-use-seinfo t))
            (cl-letf (((symbol-function 'executable-find)
                       (lambda (_program) nil)))
              (let ((info (selinux-mode--policy-info)))
                (should (eq selinux-mode--policy-info-source 'source))
                (should (gethash "file" (plist-get info :classes)))
                (should (gethash "read"
                                 (plist-get info :permissions))))))
          ;; Seinfo exists, but the query fails.
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory ref)
               (selinux-mode-cache-directory cache-dir)
               (selinux-mode-use-seinfo t))
            (cl-letf (((symbol-function 'executable-find)
                       (lambda (_program) "/bin/false"))
                      ((symbol-function 'call-process)
                       (lambda (&rest _args) 1)))
              (let ((info (selinux-mode--policy-info)))
                (should (eq selinux-mode--policy-info-source 'source))
                (should (gethash "file" (plist-get info :classes))))))
          ;; Disabling seinfo ignores an otherwise valid disk cache.
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory ref)
               (selinux-mode-cache-directory cache-dir)
               (selinux-mode-use-seinfo nil))
            (cl-letf (((symbol-function 'selinux-mode--read-policy-info-cache)
                       (lambda ()
                         (error "seinfo cache should not be read"))))
              (let ((info (selinux-mode--policy-info)))
                (should (eq selinux-mode--policy-info-source 'source))
                (should (gethash "file" (plist-get info :classes))))))
          ;; A successful but empty/garbled seinfo output falls back to source.
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory ref)
               (selinux-mode-cache-directory cache-dir)
               (selinux-mode-use-seinfo t))
            (cl-letf (((symbol-function 'executable-find)
                       (lambda (_program) "/bin/true"))
                      ((symbol-function 'call-process)
                       (lambda (&rest _args)
                         (insert "not a seinfo report\n")
                         0)))
              (let ((info (selinux-mode--policy-info)))
                (should (eq selinux-mode--policy-info-source 'source))
                (should (gethash "file" (plist-get info :classes))))))
          ;; Toggling use-seinfo at runtime switches sources on next lookup.
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory ref)
               (selinux-mode-cache-directory cache-dir)
               (selinux-mode-use-seinfo nil))
            (let ((info (selinux-mode--policy-info)))
              (should (eq selinux-mode--policy-info-source 'source))
              (should (gethash "file" (plist-get info :classes))))
            (let ((selinux-mode-use-seinfo t))
              (cl-letf
                  (((symbol-function 'selinux-mode--read-policy-info-cache)
                    (lambda ()
                      (cons t
                            (list :policy-file "/tmp/policy"
                                  :types '("cached_t")
                                  :attributes nil
                                  :roles nil
                                  :users nil
                                  :booleans nil
                                  :classes nil
                                  :permissions nil
                                  :permission-classes nil
                                  :permission-owners nil)))))
                (let ((info (selinux-mode--policy-info)))
                  (should (eq selinux-mode--policy-info-source 'seinfo))
                  (should (gethash "cached_t" (plist-get info :types)))
                  (should-not (gethash "file" (plist-get info :classes))))))
            (let ((selinux-mode-use-seinfo nil))
              (let ((info (selinux-mode--policy-info)))
                (should (eq selinux-mode--policy-info-source 'source))
                (should (gethash "file" (plist-get info :classes)))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-source-policy-info-updates-after-edits ()
  (let* ((root (make-temp-file "seltest-srcinfo-edit-" t))
         (ref (expand-file-name "refpolicy/" root))
         (inc (expand-file-name "include/" root))
         (cache-dir (expand-file-name "cache/" root))
         (classes-file
          (expand-file-name "policy/flask/security_classes" ref))
         (vectors-file
          (expand-file-name "policy/flask/access_vectors" ref))
         (module-file
          (expand-file-name "policy/modules/kernel/kernel.te" ref)))
    (unwind-protect
        (progn
          (selinux-mode-test--write classes-file "class file\n")
          (selinux-mode-test--write
           vectors-file "class file\n{\n\tread\n}\n")
          (selinux-mode-test--write
           module-file "attribute old_attr;\nrole old_role;\n")
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory ref)
               (selinux-mode-cache-directory cache-dir)
               (selinux-mode-use-seinfo nil))
            (selinux-mode--policy-info)
            (selinux-mode--refpolicy-types-table)
            (let ((info (selinux-mode--policy-info)))
              (should (gethash "file" (plist-get info :classes)))
              (should (gethash "read" (plist-get info :permissions)))
              (should (gethash "old_attr" (plist-get info :attributes)))
              (should (gethash "old_role" (plist-get info :roles))))
            ;; Edit FLASK and declaration sources externally; background
            ;; validation should refresh both declaration cache and source
            ;; policy-info.
            (selinux-mode-test--write
             classes-file "class file\nclass newclass\n")
            (selinux-mode-test--write
             vectors-file
             "class file\n{\n\tread\n}\nclass newclass\n{\n\tnewperm\n}\n")
            (selinux-mode-test--write
             module-file
             (concat "attribute old_attr;\nrole old_role;\n"
                     "attribute new_attr;\nrole new_role;\n"
                     "gen_user(new_user, , new_role, s0, s0)\n"))
            (plist-put selinux-mode--refpolicy-types-cache :last-check 0)
            (setq selinux-mode--completion-candidate-cache
                  '((stale . stale)))
            (let ((selinux-mode-external-change-check-interval 0)
                  (selinux-mode--background-step-budget 0)
                  (noninteractive nil)
                  (scheduled nil))
              (cl-letf (((symbol-function 'run-with-idle-timer)
                         (lambda (_delay _repeat function &rest _args)
                           (push function scheduled)
                           nil)))
                (selinux-mode--schedule-refpolicy-refresh)
                (setq selinux-mode--refpolicy-check-timer nil)
                (selinux-mode--refresh-refpolicy-idle)
                (while selinux-mode--refpolicy-validate-state
                  (selinux-mode--refpolicy-validate-step)))
            (should-not selinux-mode--completion-candidate-cache)
            (let ((info (selinux-mode--policy-info)))
              (should (gethash "newclass" (plist-get info :classes)))
              (should (gethash "newperm" (plist-get info :permissions)))
              (should (gethash "new_attr" (plist-get info :attributes)))
              (should (gethash "new_role" (plist-get info :roles)))
              (should (gethash "new_user" (plist-get info :users))))
            (with-temp-buffer
              (setq default-directory root)
              (should (member "newclass"
                              (selinux-mode--completion-candidate-names
                               "class")))
              (should (member "newperm"
                              (selinux-mode--completion-candidate-names
                               "permission")))
              (should (member "new_attr"
                              (selinux-mode--completion-candidate-names
                               "attribute")))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-refpolicy-nonmodule-files-and-modules ()
  (let* ((root (make-temp-file "seltest-refconfig-" t))
         (ref (expand-file-name "refpolicy/" root))
         (inc (expand-file-name "include/" root))
         (cache-dir (expand-file-name "cache/" root)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           (expand-file-name "policy/flask/security_classes" ref)
           "class file\nclass dir\n")
          (selinux-mode-test--write
           (expand-file-name "policy/flask/access_vectors" ref)
           (concat "class file\n{\n\tread\n\twrite\n}\n"
                   "class dir\n{\n\tsearch\n}\n"))
          (selinux-mode-test--write
           (expand-file-name "policy/users" ref)
           (concat "# users\n"
                   "gen_user(system_u,, system_r, s0, s0)\n"
                   "gen_user(staff_u, staff, staff_r, s0, s0)\n"))
          (selinux-mode-test--write
           (expand-file-name "policy/booleans.conf" ref)
           "# comment\ntest_bool = true\nother_bool = false\n")
          (selinux-mode-test--write
           (expand-file-name "policy/flask/initial_sids" ref)
           "sid kernel\nsid security\n")
          (selinux-mode-test--write
           (expand-file-name "policy/policy_capabilities" ref)
           "policycap network_peer_controls;\npolicycap open_perms;\n")
          (selinux-mode-test--write
           (expand-file-name "policy/modules/kernel/kernel.te" ref)
           "type kernel_domain_t;\nbool test_bool;\n")
          (selinux-mode-test--write
           (expand-file-name "policy/modules.conf" ref)
           (concat "# Layer: kernel\n"
                   "# Module: kernel\n"
                   "# Required in base\n"
                   "#\n"
                   "# Core kernel policy module.\n"
                   "#\n"
                   "kernel = base\n"))
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory ref)
               (selinux-mode-cache-directory cache-dir)
               (selinux-mode-use-seinfo nil))
            (selinux-mode--policy-info)
            (selinux-mode--refpolicy-types-table)
            (let ((info (selinux-mode--policy-info)))
              (should (gethash "system_u" (plist-get info :users)))
              (should (gethash "staff_u" (plist-get info :users)))
              (should (gethash "kernel" (plist-get info :sids)))
              (should (gethash "security" (plist-get info :sids)))
              (should (gethash "network_peer_controls"
                               (plist-get info :policycaps)))
              (should (gethash "open_perms"
                               (plist-get info :policycaps))))
            (should (equal (selinux-mode--boolean-default "test_bool")
                           "true"))
            (should (equal (selinux-mode--boolean-default "other_bool")
                           "false"))
            (with-temp-buffer
              (setq default-directory root)
              (dolist (entry '(("user" "system_u")
                               ("user" "staff_u")))
                (should (member (cadr entry)
                                (selinux-mode--completion-candidate-names
                                 (car entry))))))
            (let ((sid-defs
                   (selinux-mode--xref-source-definitions "kernel" "sid")))
              (should sid-defs)
              (should (string-match-p
                       "initial_sids"
                       (xref-file-location-file
                        (xref-item-location (car sid-defs))))))
            (let ((cap-defs
                   (selinux-mode--xref-source-definitions
                    "network_peer_controls" "policycap")))
              (should cap-defs)
              (should (string-match-p
                       "policy_capabilities"
                       (xref-file-location-file
                        (xref-item-location (car cap-defs))))))
            (should (string-match-p
                     "Default: true"
                     (selinux-mode-documentation "test_bool" "boolean")))
            (with-temp-buffer
              (setq buffer-file-name (expand-file-name "test.te" root)
                    default-directory root)
              (insert "test_bool")
              (selinux-mode)
              (goto-char (point-max))
              (should (string-match-p
                       "Default: true"
                       (selinux-mode--eldoc-documentation))))
            (let ((buf (selinux-mode--describe-symbol-buffer "test_bool")))
              (unwind-protect
                  (with-current-buffer buf
                    (should (string-match-p
                             "Boolean default: true"
                             (buffer-string))))
                (when (buffer-live-p buf)
                  (kill-buffer buf))))
            (let ((buf (selinux-mode--describe-symbol-buffer
                        "kernel_domain_t")))
              (unwind-protect
                  (with-current-buffer buf
                    (let ((text (buffer-string)))
                      (should (string-match-p "Module:" text))
                      (should (string-match-p "kernel (base)" text))
                      (should (string-match-p "Layer: kernel" text))
                      (should (string-match-p
                               "Core kernel policy module" text))))
                (when (buffer-live-p buf)
                  (kill-buffer buf))))
            ))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-policycap-sid-kind-prefixes ()
  (let* ((root (make-temp-file "seltest-sidekind-" t))
         (ref (expand-file-name "refpolicy/" root))
         (inc (expand-file-name "include/" root))
         (cache-dir (expand-file-name "cache/" root)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           (expand-file-name "policy/flask/security_classes" ref)
           "class file\n")
          (selinux-mode-test--write
           (expand-file-name "policy/flask/access_vectors" ref)
           "class file\n{\n\tread\n}\n")
          (selinux-mode-test--write
           (expand-file-name "policy/flask/initial_sids" ref)
           "sid kernel\nsid security\n")
          (selinux-mode-test--write
           (expand-file-name "policy/policy_capabilities" ref)
           "policycap network_peer_controls;\npolicycap open_perms;\n")
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory ref)
               (selinux-mode-cache-directory cache-dir)
               (selinux-mode-use-seinfo nil))
            (selinux-mode--policy-info)
            (selinux-mode--refpolicy-types-table)
            (let ((setup
                   (lambda ()
                     (setq buffer-file-name
                           (expand-file-name "test.te" root)
                           default-directory root)
                     (selinux-mode))))
              (should (member "network_peer_controls"
                              (selinux-mode-test--capf-matches
                               " pc:net" setup)))
              (should (member "open_perms"
                              (selinux-mode-test--capf-matches
                               " policycap:open" setup)))
              (should (member "kernel"
                              (selinux-mode-test--capf-matches
                               " s:ker" setup)))
              (should (member "security"
                              (selinux-mode-test--capf-matches
                               " sid:sec" setup)))
              (should (equal (delete-dups
                              (selinux-mode-test--capf-labels
                               " pc:net" setup))
                             '("policycap: ")))
              (should (equal (delete-dups
                              (selinux-mode-test--capf-labels
                               " s:ker" setup))
                             '("sid: ")))
              (should (string-match-p
                       "policycap"
                       (selinux-mode-documentation
                        "network_peer_controls" "policycap")))
              (should (string-match-p
                       "sid"
                       (selinux-mode-documentation "kernel" "sid"))))
            (let ((names (selinux-mode--all-symbol-names))
                  (pred (selinux-mode--consult-narrow-predicate
                         (selinux-mode--all-symbol-names))))
              (should (member "network_peer_controls" names))
              (should (member "kernel" names))
              (let ((consult--narrow ?K))
                (should (funcall pred "network_peer_controls"))
                (should-not (funcall pred "kernel")))
              (let ((consult--narrow ?s))
                (should (funcall pred "kernel"))
                (should-not (funcall pred "network_peer_controls"))))
            (let ((table (xref-backend-identifier-completion-table
                          'selinux-mode-xref)))
              (should (member "network_peer_controls"
                              (all-completions "pc:net" table)))
              (should (member "kernel"
                              (all-completions "s:ker" table))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-font-lock-constraint-and-context ()
  (let* ((root (make-temp-file "seltest-faces-" t))
         (inc (expand-file-name "include/" root))
         (file (expand-file-name "faces.te" root)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           file
           (concat "context system_u:object_r:foo_t:s0;\n"
                   "constrain file { read } (u1 == u2) and not "
                   "(t1 != t2) or (r1 dom r2) or (l1 incomp h1);\n"
                   "allow foo_t bar_t:file read;\n"))
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory nil)
               (selinux-mode-cache-directory (expand-file-name "cache/" root))
               (selinux-mode--policy-info-cache
                (selinux-mode-test--policy-info)))
            (with-temp-buffer
              (setq buffer-file-name file
                    default-directory root)
              (insert-file-contents file)
              (selinux-mode)
              (font-lock-ensure)
              (cl-flet ((face-of (needle)
                          (goto-char (point-min))
                          (search-forward needle)
                          (get-text-property (match-beginning 0) 'face)))
                (should (eq (face-of "system_u")
                            'selinux-mode-user-face))
                (should (eq (face-of "object_r")
                            'selinux-mode-role-face))
                (should (eq (face-of "foo_t")
                            'selinux-mode-type-face))
                (should (eq (face-of "s0")
                            'selinux-mode-context-face))
                (dolist (needle '("u1" "u2" "t1" "t2" "r1" "r2"
                                  "l1" "h1" "dom" "incomp" "and" "not"))
                  (should (eq (face-of needle)
                              'selinux-mode-constraint-face)))
                ;; Rule target:class should not be mistaken for a context.
                (should-not (eq (face-of "bar_t")
                                'selinux-mode-role-face))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-source-policy-info-cil-classes ()
  (let* ((root (make-temp-file "seltest-cilclasses-" t))
         (ref (expand-file-name "refpolicy/" root))
         (inc (expand-file-name "include/" root))
         (cache-dir (expand-file-name "cache/" root)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           (expand-file-name "policy/test.cil" ref)
           (concat "; (class fake (bad))\n"
                   "(common file (getattr read write))\n"
                   "(class file (execute))\n"
                   "(class dir (search))\n"
                   "(classcommon dir file)\n"
                   "(classcommon file file)\n"
                   "(classpermission read_dir_perms)\n"
                   "(classpermissionset read_dir_perms "
                   "(dir (getattr search)))\n"
                   "(filecon \"/tmp/(class fake)\" any "
                   "(file (read)))\n"))
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory ref)
               (selinux-mode-cache-directory cache-dir)
               (selinux-mode-use-seinfo nil))
            (let ((info (selinux-mode--policy-info)))
              (should (gethash "file" (plist-get info :classes)))
              (should (gethash "dir" (plist-get info :classes)))
              (should-not (gethash "fake" (plist-get info :classes)))
              (should (gethash "read" (plist-get info :permissions)))
              (should (gethash "search" (plist-get info :permissions)))
              (should (equal (selinux-mode--permission-classes "read")
                             '("dir" "file")))
              (should (member "common file"
                              (selinux-mode--permission-owners "read"))))
            (selinux-mode--refpolicy-types-table)
            (with-temp-buffer
              (setq default-directory root)
              (should (member "file"
                              (selinux-mode--completion-candidate-names
                               "class")))
              (should (member "dir"
                              (selinux-mode--completion-candidate-names
                               "class")))
              (should (member "read"
                              (selinux-mode--completion-candidate-names
                               "permission")))
              (should (member "read_dir_perms"
                              (selinux-mode--completion-candidate-names
                               "perms")))
              (should (string-match-p
                       "classpermission"
                       (selinux-mode-documentation
                        "read_dir_perms" "perms")))
              (should (selinux-mode--xref-source-definitions "file")))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-typebounds-completion-xref-imenu ()
  (let* ((root (make-temp-file "seltest-typebounds-" t))
         (proj (expand-file-name "proj/" root))
         (inc (expand-file-name "include/" root))
         (te (expand-file-name "bounds.te" proj))
         (cil (expand-file-name "bounds.cil" proj)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           te "typebounds parent_t child_t, child2_t;\n")
          (selinux-mode-test--write
           cil "(typebounds cil_parent_t cil_child_t)\n")
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory nil)
               (selinux-mode-cache-directory (expand-file-name "cache/" root))
               (selinux-mode--policy-info-cache
                (selinux-mode-test--policy-info)))
            (let ((buffer (find-file-noselect te)))
              (unwind-protect
                  (with-current-buffer buffer
                    (setq default-directory proj)
                    (selinux-mode)
                    (dolist (name '("parent_t" "child_t" "child2_t"))
                      (should (member name
                                      (selinux-mode--local-type-names)))
                      (should (member
                               name
                               (selinux-mode--completion-candidate-names
                                "type"))))
                    (should (selinux-mode--xref-source-definitions
                             "child_t" "type"))
                    (let ((dbuf
                           (selinux-mode--describe-symbol-buffer
                            "child_t")))
                      (unwind-protect
                          (with-current-buffer dbuf
                            (should (string-match-p
                                     "bounds.te" (buffer-string))))
                        (when (buffer-live-p dbuf)
                          (kill-buffer dbuf))))
                    (let ((type-entries
                           (cdr (assoc "Type"
                                       (selinux-mode-imenu-create-index)))))
                      (dolist (name '("parent_t" "child_t" "child2_t"))
                        (should (assoc name type-entries))))))
                (when (buffer-live-p buffer)
                  (kill-buffer buffer))))
            (let ((buffer (find-file-noselect cil)))
              (unwind-protect
                  (with-current-buffer buffer
                    (setq default-directory proj)
                    (selinux-mode)
                    (dolist (name '("cil_parent_t" "cil_child_t"))
                      (should (member name
                                      (selinux-mode--local-type-names)))
                      (should (member
                               name
                               (selinux-mode--completion-candidate-names
                                "type"))))
                    (should (selinux-mode--xref-source-definitions
                             "cil_child_t" "type"))
                    (let ((type-entries
                           (cdr (assoc "Type"
                                       (selinux-mode-imenu-create-index)))))
                      (dolist (name '("cil_parent_t" "cil_child_t"))
                        (should (assoc name type-entries))))))
                (when (buffer-live-p buffer)
                  (kill-buffer buffer))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-doc-formatting-advanced ()
  (let* ((root (make-temp-file "seltest-doc2-" t))
         (file (expand-file-name "complex.if" root))
         (spt (expand-file-name "support.spt" root)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           file
           (concat
            "## <summary>\n"
            "## Short summary.\n"
            "## </summary>\n"
            "## <desc>\n"
            "## <p>Paragraph one with detailed description that is long but should wrap cleanly at seventy-eight columns.</p>\n"
            "## <p>Unrelated second paragraph.</p>\n"
            "## <p>Long URL https://example.com/very/long/path/segment/that/exceeds/the/seventy/eight/column/limit/by/a/lot.html</p>\n"
            "## <ul>\n"
            "## <li>First list item that is long enough that it might wrap across lines when formatted by the documentation renderer.</li>\n"
            "## <li>Second item.</li>\n"
            "## </ul>\n"
            "## <p>\n"
            "## type foo_t;\n"
            "## allow foo_t bar_t:file { read write };\n"
            "## </p>\n"
            "## <p>After code prose.</p>\n"
            "## </desc>\n"
            "## <required val=\"true\">Required text here.</required>\n"
            "## <infoflow type=\"both\" weight=\"10\"/> Flow.</p>\n"
            "## <p>Rolecap <rolecap/> and rolebase <rolebase/> text.</p>\n"
            "## <param name=\"domain\">\n"
            "## <summary>Domain allowed access.</summary>\n"
            "## <summary>Second domain summary.</summary>\n"
            "## </param>\n"
            "## <param name=\"long_param\">\n"
            "## <summary>A parameter with a very long URL https://example.com/very/long/path/segment/that/exceeds/the/seventy/eight/column/limit/by/a/lot.html</summary>\n"
            "## </param>\n"
            "#\n"
            "interface(`foo_if',`\n"
            "')\n"
            "\n"
            "## <summary>Alpha.</summary>\n"
            "## <desc><p>Beta.</p></desc>\n"
            "#\n"
            "template(`foo_template',`\n"
            "')\n"))
          (selinux-mode-test--write
           spt
           (concat "# Macro documentation that is long enough to require wrapping at seventy-eight columns for readability.\n"
                   "define(`support_macro',`\n"
                   "')\n"))
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory root)
               (selinux-mode-refpolicy-directory nil)
               (selinux-mode-cache-directory (expand-file-name "cache/" root)))
            (with-temp-buffer
              (insert-file-contents file)
              (selinux-mode)
              (goto-char (point-min))
              (search-forward "interface(`foo_if'")
              (let ((doc (selinux-mode--documentation-above
                          (match-beginning 0))))
                (should (string-match-p "Short summary\\." doc))
                (should (string-match-p "Unrelated second paragraph\\." doc))
                (should (string-match-p "\n- First list item" doc))
                (should (string-match-p "\n- Second item\\." doc))
                (should (string-match-p "type foo_t;\nallow foo_t bar_t:file { read write };"
                                        doc))
                (should (string-match-p "After code prose\\." doc))
                (should (string-match-p "Required text here\\." doc))
                (should (string-match-p "Flow\\." doc))
                (should (string-match-p "Rolecap" doc))
                (should (string-match-p "rolebase" doc))
                (should (string-match-p "domain: Domain allowed access\\. Second domain summary\\."
                                        doc))
                (should (string-match-p "long_param: A parameter with a very long URL"
                                        doc))
                (dolist (line (split-string doc "\n"))
                  (should (<= (length line) 78))))
              (goto-char (point-min))
              (search-forward "template(`foo_template'")
              (let ((doc (selinux-mode--documentation-above
                          (match-beginning 0))))
                (should (string-match-p "Alpha\\." doc))
                (should (string-match-p "Beta\\." doc))))
            (let* ((entries (selinux-mode--parse-file spt))
                   (entry (cl-find "support_macro" entries
                                   :key #'selinux-mode-entry-name
                                   :test #'equal)))
              (should entry)
              (should (string-match-p
                       "Macro documentation"
                       (selinux-mode--entry-documentation entry))))
            (should (equal (selinux-mode--format-doc-param
                            "domain" "<p>No summary</p>")
                           "domain"))))
      (delete-directory root t)))
  ;; Permission definitions are complete strings with no duplicate names.
  (let ((names (mapcar #'car selinux-mode-permission-definitions)))
    (should (= (length names) (length (delete-dups names))))
    (dolist (entry selinux-mode-permission-definitions)
      (should (stringp (car entry)))
      (should (stringp (cdr entry)))
      (should-not (string-empty-p (cdr entry)))))
  (dolist (name '("read" "write" "relabelfrom" "quotaget" "mount"))
    (should (assoc name selinux-mode-permission-definitions))))

(ert-deftest selinux-mode-test-indentation-edge-cases ()
  (with-temp-buffer
    (setq buffer-file-name "/tmp/edge.if")
    (insert (concat
             "interface(`foo_if',`\n"
             "    gen_require(`\n"
             "        type foo_t;\n"
             "    ')\n"
             "  # comment inside interface\n"
             "    optional_policy(`\n"
             "        allow $1 foo_t:file read;\n"
             "    ')\n"
             "')\n"))
    (selinux-mode)
    (should indent-tabs-mode)
    (indent-region (point-min) (point-max))
    (should (equal (buffer-string)
                   (concat
                    "interface(`foo_if',`\n"
                    "\tgen_require(`\n"
                    "\t\ttype foo_t;\n"
                    "\t')\n"
                    "\t# comment inside interface\n"
                    "\toptional_policy(`\n"
                    "\t\tallow $1 foo_t:file read;\n"
                    "\t')\n"
                    "')\n"))))
  (with-temp-buffer
    (setq buffer-file-name "/tmp/edge.spt")
    (insert (concat
             "define(`foo_macro',`\n"
             "  allow $1 foo_t:file read;\n"
             "  optional_policy(`\n"
             "      allow $1 bar_t:file write;\n"
             "  ')\n"
             "')\n"))
    (selinux-mode)
    (indent-region (point-min) (point-max))
    (should (equal (buffer-string)
                   (concat
                    "define(`foo_macro',`\n"
                    "\tallow $1 foo_t:file read;\n"
                    "\toptional_policy(`\n"
                    "\t\tallow $1 bar_t:file write;\n"
                    "\t')\n"
                    "')\n"))))
  (with-temp-buffer
    (setq buffer-file-name "/tmp/edge-ifdef.te")
    (insert (concat
             "ifdef(`foo',`\n"
             "    allow foo_t bar_t:file read;\n"
             "')\n"
             "ifelse($2,`system_r',`\n"
             "    role_transition $2 $4 system_r;\n"
             "',`\n"
             "    optional_policy(`\n"
             "        allow $2 system_r;\n"
             "    ')\n"
             "')\n"))
    (selinux-mode)
    (indent-region (point-min) (point-max))
    (should (equal (buffer-string)
                   (concat
                    "ifdef(`foo',`\n"
                    "\tallow foo_t bar_t:file read;\n"
                    "')\n"
                    "ifelse($2,`system_r',`\n"
                    "\trole_transition $2 $4 system_r;\n"
                    "',`\n"
                    "\toptional_policy(`\n"
                    "\t\tallow $2 system_r;\n"
                    "\t')\n"
                    "')\n"))))
  (with-temp-buffer
    (setq buffer-file-name "/tmp/edge.cil")
    (insert (concat
             "(allow example_t\n"
             "    example_t\n"
             "    (file\n"
             "      (read write)\n"
             "    )\n"
             ")\n"))
    (selinux-mode)
    (indent-region (point-min) (point-max))
    (should (equal (buffer-string)
                   (concat
                    "(allow example_t\n"
                    "    example_t\n"
                    "    (file\n"
                    "        (read write)\n"
                    "    )\n"
                    ")\n"))))
  ;; Point after code stays after code when the line is reindented.
  (with-temp-buffer
    (setq buffer-file-name "/tmp/point.te")
    (insert "    allow foo_t bar_t:file read;\n")
    (selinux-mode)
    (goto-char (point-min))
    (end-of-line)
    (let ((before (point)))
      (selinux-mode-indent-line)
      (should (<= (point) before))
      (should (eolp))
      (should (eq (char-before) ?\;))
      (should (equal (buffer-string)
                     "allow foo_t bar_t:file read;\n")))))

(ert-deftest selinux-mode-test-mode-setup-and-auto-mode ()
  (dolist (extension '("te" "if" "spt" "fc" "cil"))
    (let ((mode (assoc-default
                 (format "example.%s" extension)
                 auto-mode-alist #'string-match)))
      (should (eq mode 'selinux-mode))))
  (dolist (file '("/repo/policy/users"
                  "/repo/policy/booleans.conf"
                  "/repo/policy/flask/security_classes"
                  "/repo/policy/flask/access_vectors"
                  "/repo/policy/flask/initial_sids"
                  "/repo/policy/global_booleans"
                  "/repo/policy/global_tunables"
                  "/repo/policy/policy_capabilities"
                  "/repo/policy/context_defaults"
                  "/repo/policy/constraints"
                  "/repo/policy/mls"
                  "/repo/policy/mcs"
                  "/repo/policy/modules.conf"))
    (should (eq (assoc-default file auto-mode-alist #'string-match)
                'selinux-mode)))
  (should (seq-some
           (lambda (entry)
             (and (consp entry)
                  (stringp (car entry))
                  (string-match-p (car entry)
                                  "policy_module(foo, 1.0)\n")
                  (eq (cdr entry) 'selinux-mode)))
           magic-mode-alist))
  (should (seq-some
           (lambda (entry)
             (and (consp entry)
                  (stringp (car entry))
                  (string-match-p (car entry)
                                  "# leading comment\npolicy_module(foo, 1.0)\n")
                  (eq (cdr entry) 'selinux-mode)))
           magic-mode-alist))
  (dolist (case '(("te" selinux-mode-syntax-table "# "
                   selinux-mode-policy-font-lock-defaults t)
                  ("if" selinux-mode-syntax-table "# "
                   selinux-mode-policy-font-lock-defaults t)
                  ("spt" selinux-mode-syntax-table "# "
                   selinux-mode-policy-font-lock-defaults t)
                  ("fc" selinux-mode-syntax-table "# "
                   selinux-mode-fc-font-lock-defaults nil)
                  ("cil" selinux-mode-cil-syntax-table "; "
                   selinux-mode-cil-font-lock-defaults nil)))
    (with-temp-buffer
      (setq buffer-file-name (format "/tmp/setup.%s" (nth 0 case)))
      (selinux-mode)
      (should (eq (syntax-table) (symbol-value (nth 1 case))))
      (should (equal comment-start (nth 2 case)))
      (should (eq font-lock-defaults (symbol-value (nth 3 case))))
      (should (eq indent-tabs-mode (nth 4 case)))
      (should (eq indent-line-function 'selinux-mode-indent-line))
      (should (memq 'selinux-mode-completion-at-point
                    completion-at-point-functions))
      (should (memq 'selinux-mode--xref-backend
                    xref-backend-functions))
      (should (memq 'selinux-mode--eldoc-documentation
                    eldoc-documentation-functions))
      (should (memq 'selinux-mode--invalidate-local-types
                    after-save-hook))
      (should (memq 'selinux-mode--invalidate-fc-regex-cache
                    after-save-hook))
      (when (member (nth 0 case) '("te" "if" "spt"))
        (should (= tab-width 8)))))
  (should (commandp 'selinux-mode-describe-symbol))
  (should (commandp 'selinux-mode-cache-info))
  (should (commandp 'selinux-mode-refresh-cache)))

(ert-deftest selinux-mode-test-commands-edge-cases ()
  (let* ((root (make-temp-file "seltest-cmd-" t))
         (inc (expand-file-name "include/" root))
         (proj (expand-file-name "proj/" root))
         (te (expand-file-name "proj.te" proj)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           (expand-file-name "foo.if" inc)
           (concat "## <summary>Interface docs.</summary>\n"
                   "#\n"
                   "interface(`inc_if',`\n')\n"))
          (selinux-mode-test--write
           (expand-file-name "all_perms.spt" inc)
           (concat "# Permission set docs.\n"
                   "define(`foo_perm_set',`{ read write }')\n"))
          (selinux-mode-test--write te "type foo_t;\n")
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory nil)
               (selinux-mode-cache-directory (expand-file-name "cache/" root))
               (selinux-mode--policy-info-cache (selinux-mode-test--policy-info)))
            (with-current-buffer (find-file-noselect te)
              (setq default-directory proj)
              (selinux-mode)
              (should (member "foo_t" (selinux-mode--local-type-names)))
              (let* ((buffer (selinux-mode--describe-symbol-buffer
                              "no_such_symbol"))
                     (text (with-current-buffer buffer (buffer-string))))
                (should (string-match-p "Kinds: (unknown)" text))
                (should (string-match-p "(none found)" text))
                (with-current-buffer buffer
                  (should buffer-read-only)))
              (let ((text (with-current-buffer
                              (selinux-mode--describe-symbol-buffer "inc_if")
                            (buffer-string))))
                (should (string-match-p "Kinds: interface" text))
                (should (string-match-p "Interface docs\\." text))
                (should (string-match-p "foo\\.if:" text)))
              (let ((text (with-current-buffer
                              (selinux-mode--describe-symbol-buffer
                               "foo_perm_set")
                            (buffer-string))))
                (should (string-match-p "Kinds: perms" text))
                (should (string-match-p "perms expansion:" text))
                (should (string-match-p "{ read write }" text)))
              (let ((text (with-current-buffer
                              (selinux-mode--describe-symbol-buffer "file")
                            (buffer-string))))
                (should (string-match-p "Kinds: class" text))
                (should (string-match-p "Permissions:" text))
                (should (string-match-p "relabelfrom" text)))
              ;; Describe buffer is reused.
              (should (eq (selinux-mode--describe-symbol-buffer "foo_t")
                          (selinux-mode--describe-symbol-buffer "foo_t")))
              ;; Cache info reflects dirty project cache state.
              (plist-put selinux-mode--local-types-cache :dirty t)
              (let* ((buffer (selinux-mode--cache-info-buffer))
                     (text (with-current-buffer buffer (buffer-string))))
                (should (string-match-p "dirty=yes" text))
                (should (string-match-p "types=" text))
                (with-current-buffer buffer
                  (should buffer-read-only))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-font-lock-more-faces ()
  (selinux-mode-test--with-env
      ((selinux-mode-include-directory (make-temp-file "seltest-fl-" t))
       (selinux-mode-refpolicy-directory nil)
       (selinux-mode-cache-directory (make-temp-file "seltest-flcache-" t))
       (selinux-mode--policy-info-cache (selinux-mode-test--policy-info)))
    (with-temp-buffer
      (setq buffer-file-name "/tmp/faces.te")
      (insert (concat
               "# comment\n"
               "policy_module(foo, 1.0)\n"
               "type foo_t;\n"
               "typeattribute foo_t domain;\n"
               "role system_r types foo_t;\n"
               "user system_u roles system_r;\n"
               "gen_bool allow_execheap false;\n"
               "allow foo_t foo_t:file read;\n"))
      (selinux-mode)
      (font-lock-ensure)
      (cl-flet ((face-of (snippet &optional offset)
                  (goto-char (point-min))
                  (search-forward snippet)
                  (get-text-property (+ (match-beginning 0) (or offset 0))
                                     'face)))
        (should (memq (face-of "# comment")
                      '(font-lock-comment-face
                        font-lock-comment-delimiter-face)))
        (should (eq (face-of "policy_module") 'selinux-mode-m4-face))
        (should (eq (face-of "type foo_t;" (length "type "))
                    'selinux-mode-type-face))
        (should (eq (face-of "typeattribute foo_t domain;"
                             (length "typeattribute foo_t "))
                    'selinux-mode-attribute-face))
        (should (eq (face-of "role system_r types foo_t;"
                             (length "role "))
                    'selinux-mode-role-face))
        (should (eq (face-of "user system_u roles system_r;"
                             (length "user "))
                    'selinux-mode-user-face))
        (should (eq (face-of "gen_bool allow_execheap false;"
                             (length "gen_bool "))
                    'selinux-mode-boolean-face))
        (should (eq (face-of "allow foo_t foo_t:file read;")
                    'selinux-mode-keyword-face))
        (should (eq (face-of "allow foo_t foo_t:file read;"
                             (length "allow foo_t foo_t:"))
                    'selinux-mode-class-face))
        (should (eq (face-of "allow foo_t foo_t:file read;"
                             (length "allow foo_t foo_t:file "))
                    'selinux-mode-permission-face))))
    (with-temp-buffer
      (setq buffer-file-name "/tmp/faces.fc")
      (insert "/usr/bin/foo -- gen_context(system_u:object_r:foo_t,s0)\n")
      (selinux-mode)
      (font-lock-ensure)
      (cl-flet ((face-of (snippet &optional offset)
                  (goto-char (point-min))
                  (search-forward snippet)
                  (get-text-property (+ (match-beginning 0) (or offset 0))
                                     'face)))
        (should (eq (face-of "/usr/bin/foo") 'selinux-mode-path-face))
        (should (eq (face-of "gen_context") 'selinux-mode-m4-face))
        (should (eq (face-of "system_u") 'selinux-mode-user-face))
        (should (eq (face-of "foo_t") 'selinux-mode-type-face))))
    (with-temp-buffer
      (setq buffer-file-name "/tmp/faces.cil")
      (insert "; comment\n(type foo_t)\n(allow foo_t foo_t (file (read)))\n")
      (selinux-mode)
      (font-lock-ensure)
      (cl-flet ((face-of (snippet &optional offset)
                  (goto-char (point-min))
                  (search-forward snippet)
                  (get-text-property (+ (match-beginning 0) (or offset 0))
                                     'face)))
        (should (memq (face-of "; comment")
                      '(font-lock-comment-face
                        font-lock-comment-delimiter-face)))
        (should (eq (face-of "(type" 1) 'selinux-mode-keyword-face))
        (should (eq (face-of "foo_t") 'selinux-mode-type-face))
        (should (eq (face-of "(allow" 1) 'selinux-mode-keyword-face))
        (should (eq (face-of "(file" 1) 'selinux-mode-class-face))
        (should (eq (face-of "(read" 1) 'selinux-mode-permission-face))))
    (with-temp-buffer
      (setq buffer-file-name "/tmp/faces-perm.te")
      (insert "allow foo_t foo_t:file read;\n")
      (selinux-mode)
      (font-lock-ensure)
      (goto-char (point-min))
      (search-forward "file read")
      (goto-char (+ (match-beginning 0) (length "file ")))
      (should (eq (get-text-property (point) 'face)
                  'selinux-mode-permission-face)))))

(ert-deftest selinux-mode-test-parser-robustness ()
  (let* ((root (make-temp-file "seltest-parser-" t))
         (inc (expand-file-name "include/" root))
         (proj (expand-file-name "proj/" root))
         (te (expand-file-name "types.te" proj))
         (ifile (expand-file-name "trailing.if" inc))
         (spt (expand-file-name "macros.spt" inc))
         (cil (expand-file-name "forms.cil" proj))
         (crlf (expand-file-name "crlf.te" proj))
         (no-newline (expand-file-name "last.te" proj)))
    (unwind-protect
        (progn
          (selinux-mode-test--write
           te
           (concat "type multi_a_t, multi_b_t;\n"
                   "typealias alias_a_t;\n"
                   "typeattribute multi_a_t domain;\n"
                   "gen_require(`\n"
                   "\ttype req_t;\n"
                   "')\n"
                   "require {\n"
                   "\ttype req2_t;\n"
                   "}\n"
                   "type declared_t;\n"))
          (selinux-mode-test--write
           ifile
           (concat "interface(`first_if',`\n')\n"
                   "interface(`second_if',`\n\tallow $1 first_if;\n') # trailing\n"))
          (selinux-mode-test--write
           spt
           (concat "define(`plain_macro',`\n')\n"
                   "## <summary>Documented macro.</summary>\n"
                   "#\n"
                   "define(`documented_macro',`\n')\n"))
          (selinux-mode-test--write
           cil
           (concat "(type cil_a_t)\n"
                   "(typealias cil_alias_t)\n"
                   "(common cil_common (getattr))\n"
                   "(sid cil_sid)\n"))
          (selinux-mode-test--write
           crlf "type crlf_t;\r\nallow crlf_t crlf_t:file read;\r\n")
          (selinux-mode-test--write
           no-newline "type last_t;")
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory inc)
               (selinux-mode-refpolicy-directory nil)
               (selinux-mode-cache-directory (expand-file-name "cache/" root))
               (selinux-mode--policy-info-cache (selinux-mode-test--policy-info)))
            ;; Multi-name, alias, and require blocks.
            (with-current-buffer (find-file-noselect te)
              (setq default-directory proj)
              (selinux-mode)
              (let ((names (selinux-mode--local-type-names)))
                (dolist (name '("multi_a_t" "multi_b_t" "alias_a_t"
                                "declared_t"))
                  (should (member name names))))
              (should (selinux-mode--local-type-declaration "declared_t"))
              (should-not (selinux-mode--local-type-declaration "req_t")))
            ;; Interface with trailing text after closing `' )'.
            (let* ((entries (selinux-mode--parse-file ifile))
                   (names (mapcar #'selinux-mode-entry-name entries)))
              (should (member "first_if" names))
              (should (member "second_if" names)))
            ;; Macros with/without docs and classification.
            (let* ((entries (selinux-mode--parse-file spt))
                   (plain (cl-find "plain_macro" entries
                                   :key #'selinux-mode-entry-name
                                   :test #'equal))
                   (documented (cl-find "documented_macro" entries
                                        :key #'selinux-mode-entry-name
                                        :test #'equal)))
              (should (equal (selinux-mode-entry-kind plain) "macro"))
              (should-not (selinux-mode--entry-documentation plain))
              (should (string-match-p
                       "Documented macro"
                       (selinux-mode--entry-documentation documented))))
            ;; CIL multiple declaration forms.
            (with-current-buffer (find-file-noselect cil)
              (setq default-directory proj)
              (selinux-mode)
              (should (member "cil_a_t" (selinux-mode--local-type-names)))
              (should (member "cil_alias_t"
                              (selinux-mode--local-type-names))))
            ;; CRLF and missing trailing newline.
            (with-current-buffer (find-file-noselect crlf)
              (setq default-directory proj)
              (selinux-mode)
              (should (member "crlf_t" (selinux-mode--local-type-names))))
            (with-current-buffer (find-file-noselect no-newline)
              (setq default-directory proj)
              (selinux-mode)
              (should (member "last_t" (selinux-mode--local-type-names))))))
      (delete-directory root t))))

(ert-deftest selinux-mode-test-project-scope-across-subdirs ()
  (let* ((root (make-temp-file "seltest-scope-" t))
         (sub (expand-file-name "sub/" root))
         (a (expand-file-name "a.te" root))
         (b (expand-file-name "b.te" sub)))
    (unwind-protect
        (progn
          (make-directory sub t)
          (selinux-mode-test--write a "type root_t;\n")
          (selinux-mode-test--write b "type sub_t;\n")
          (unless (member (call-process "git" nil nil nil "-C" root
                                        "init" "-q")
                          '(0 nil))
            (error "git init failed"))
          (selinux-mode-test--with-env
              ((selinux-mode-include-directory (expand-file-name "inc/" root))
               (selinux-mode-refpolicy-directory nil)
               (selinux-mode-cache-directory (expand-file-name "cache/" root))
               (selinux-mode--policy-info-cache (selinux-mode-test--policy-info)))
            (let ((ba (find-file-noselect a))
                  (bb (find-file-noselect b)))
              (with-current-buffer ba
                (setq default-directory root)
                (selinux-mode)
                (should (equal (selinux-mode--local-types-scope)
                               (with-current-buffer bb
                                 (selinux-mode--local-types-scope))))
                (selinux-mode--local-type-names)
                (selinux-mode--local-type-fc-regexes "root_t")
                (let ((types-cache selinux-mode--local-types-cache)
                      (fc-cache selinux-mode--fc-regex-cache))
                  (with-current-buffer bb
                    (setq default-directory sub)
                    (selinux-mode)
                    (selinux-mode--local-type-names)
                    (selinux-mode--local-type-fc-regexes "sub_t")
                    (should (eq selinux-mode--local-types-cache
                                types-cache))
                    (should (eq selinux-mode--fc-regex-cache
                                fc-cache))))))))
      (delete-directory root t))))

(provide 'selinux-mode-test)
;;; selinux-mode-test.el ends here
