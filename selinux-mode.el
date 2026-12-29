;;; selinux-mode.el --- Major mode for SELinux policy source -*- lexical-binding: t; -*-

;; Copyright (C) 2026

;; Author: sdobrau
;; Keywords: tools, selinux, languages
;; Version: 0.2.0
;; Package-Requires: ((emacs "29.1"))

;;; Commentary:

;; Major mode for SELinux reference policy source files (.te, .if, .spt)
;; with basic support for file context (.fc) and CIL (.cil) files.
;;
;; Font locking combines:
;; - policy rule/declaration keywords and m4 control words
;; - the built-in cached interface/macro/permission-set/class-set/type index
;; - optional policy symbol information (types, attributes, roles, users,
;;   booleans, classes, permissions) queried from `seinfo'
;; - completion at point for interfaces, macros, permission sets, class sets,
;;   types, attributes, roles, users, booleans, classes, and permissions (with
;;   m:/i:/ps:/cs:/t:/a:/r:/u:/b:/c:/p: kind prefixes, plus permission-context
;;   completion inside allow/class permission lists)
;; - eldoc support for interfaces/macros (definition location and comment
;;   docs), class/permission sets, permissions, and policy-info symbol kinds
;; - xref backend for definitions and references, imenu, and defun navigation
;; - indentation for m4 policy blocks and CIL forms
;; - describe-symbol and cache-info commands

;;; Code:

(require 'cl-lib)
(require 'subr-x)
(require 'rx)
(require 'xref)
(require 'project)
(require 'eldoc)

(defvar consult--narrow nil)
(declare-function consult--read "consult" (table &rest options))
(declare-function consult-narrow "consult" (key))

(defgroup selinux-mode nil
  "Major mode and font-lock support for SELinux policy source."
  :group 'languages
  :prefix "selinux-mode-")

(defcustom selinux-mode-use-seinfo t
  "When non-nil, query `seinfo' for policy symbol information.

If non-nil, `selinux-mode' caches types, attributes, roles, users,
booleans, classes, and permissions from the currently installed policy
for font locking.  If `seinfo' is unavailable or this is nil, the same
information is derived from the configured refpolicy source tree (FLASK
class/access-vector files and `.te'/`.if'/`.cil' declarations), with
declaration contexts, suffix heuristics, and the definition index as
additional fallbacks."
  :type 'boolean
  :group 'selinux-mode)

(defcustom selinux-mode-seinfo-program "seinfo"
  "Program name used to query SELinux policy information."
  :type 'string
  :group 'selinux-mode)

;;; Faces

(defface selinux-mode-keyword-face
  '((t :inherit font-lock-keyword-face))
  "Face for SELinux rule and declaration keywords."
  :group 'selinux-mode)

(defface selinux-mode-m4-face
  '((t :inherit font-lock-preprocessor-face))
  "Face for m4 control words and policy definition wrappers."
  :group 'selinux-mode)

(defface selinux-mode-m4-quote-face
  '((t :inherit font-lock-comment-delimiter-face))
  "Face for m4 backtick/apostrophe quote delimiters."
  :group 'selinux-mode)

(defface selinux-mode-type-face
  '((t :inherit font-lock-type-face))
  "Face for SELinux types."
  :group 'selinux-mode)

(defface selinux-mode-attribute-face
  '((t :inherit font-lock-type-face :slant italic))
  "Face for SELinux type attributes."
  :group 'selinux-mode)

(defface selinux-mode-symbol-face
  '((t :inherit font-lock-function-name-face))
  "Base face for interfaces, macros, sets, and object classes."
  :group 'selinux-mode)

(defface selinux-mode-interface-face
  '((t :inherit selinux-mode-symbol-face))
  "Face for SELinux interface names."
  :group 'selinux-mode)

(defface selinux-mode-macro-face
  '((t :inherit selinux-mode-symbol-face))
  "Face for SELinux support macro names."
  :group 'selinux-mode)

(defface selinux-mode-perms-face
  '((t :inherit selinux-mode-symbol-face))
  "Face for SELinux permission-set names."
  :group 'selinux-mode)

(defface selinux-mode-class-set-face
  '((t :inherit selinux-mode-symbol-face))
  "Face for SELinux class-set names."
  :group 'selinux-mode)

(defface selinux-mode-class-face
  '((t :inherit selinux-mode-symbol-face))
  "Face for SELinux object classes."
  :group 'selinux-mode)

(defface selinux-mode-permission-face
  '((t :inherit font-lock-constant-face))
  "Face for individual SELinux permission names."
  :group 'selinux-mode)

(defface selinux-mode-definition-face
  '((t :inherit selinux-mode-symbol-face :weight bold))
  "Face for names defined by `interface', `define', or `template'."
  :group 'selinux-mode)

(defface selinux-mode-parameter-face
  '((t :inherit font-lock-variable-name-face))
  "Face for m4 positional parameters such as `$1' and `$2'."
  :group 'selinux-mode)

(defface selinux-mode-role-face
  '((t :inherit font-lock-variable-name-face))
  "Face for SELinux roles."
  :group 'selinux-mode)

(defface selinux-mode-user-face
  '((t :inherit font-lock-variable-name-face))
  "Face for SELinux users."
  :group 'selinux-mode)

(defface selinux-mode-boolean-face
  '((t :inherit font-lock-constant-face))
  "Face for SELinux booleans and tunables."
  :group 'selinux-mode)

(defface selinux-mode-path-face
  '((t :inherit font-lock-string-face))
  "Face for file-context path patterns."
  :group 'selinux-mode)

(defface selinux-mode-context-face
  '((t :inherit font-lock-string-face))
  "Face for security context MLS/MCS level components."
  :group 'selinux-mode)

(defface selinux-mode-constraint-face
  '((t :inherit font-lock-builtin-face))
  "Face for SELinux constraint/MLS expression keywords and variables."
  :group 'selinux-mode)

;;; Syntax tables

(defvar selinux-mode-syntax-table
  (let ((table (make-syntax-table prog-mode-syntax-table)))
    (modify-syntax-entry ?_ "w" table)
    (modify-syntax-entry ?# "<" table)
    (modify-syntax-entry ?\n ">" table)
    ;; m4 uses ` and ' as quote delimiters, not as strings.
    (modify-syntax-entry ?` "." table)
    (modify-syntax-entry ?' "." table)
    (modify-syntax-entry ?$ "." table)
    table)
  "Syntax table for SELinux policy source files.")

(defvar selinux-mode-cil-syntax-table
  (let ((table (make-syntax-table prog-mode-syntax-table)))
    (modify-syntax-entry ?_ "w" table)
    (modify-syntax-entry ?\; "<" table)
    (modify-syntax-entry ?\n ">" table)
    (modify-syntax-entry ?\" "\"" table)
    table)
  "Syntax table for SELinux CIL files.")

;;; Definition index and xref backend

(defcustom selinux-mode-include-directory 'auto
  "Directory or list of directories containing policy interface headers.

When the symbol `auto', search common policy include locations and use
the first one that exists, preferring paths appropriate for the current
distribution (detected from `/etc/os-release') and the active
SELINUXTYPE in `/etc/selinux/config'.

The parser looks recursively for `.if' and `.spt' files below each
directory.  Changing this value does not update the definition index
immediately; run `selinux-mode-refresh-cache' to rebuild it."
  :type '(choice (const :tag "Auto-detect from distribution" auto)
                 directory
                 (repeat :tag "Directories" directory))
  :group 'selinux-mode)

(defcustom selinux-mode-policy-extensions '("te" "if" "fc" "cil" "spt")
  "File extensions considered SELinux policy source files."
  :type '(repeat string)
  :group 'selinux-mode)

(defun selinux-mode--default-cache-directory ()
  "Return the cache directory, even before its defcustom is evaluated."
  (if (boundp 'selinux-mode-cache-directory)
      (expand-file-name selinux-mode-cache-directory)
    (expand-file-name "data/selinux-mode" user-emacs-directory)))

(defun selinux-mode--saved-refpolicy-directory-file ()
  "Return the file storing the last downloaded refpolicy directory."
  (expand-file-name "refpolicy-directory"
                    (selinux-mode--default-cache-directory)))

(defun selinux-mode--saved-refpolicy-directory ()
  "Return the saved downloaded refpolicy directory, if readable."
  (let ((file (selinux-mode--saved-refpolicy-directory-file)))
    (when (file-readable-p file)
      (condition-case nil
          (with-temp-buffer
            (insert-file-contents file)
            (let ((directory (string-trim (buffer-string))))
              (and (not (string-empty-p directory))
                   directory)))
        (error nil)))))

(defun selinux-mode--write-saved-refpolicy-directory (directory)
  "Persist DIRECTORY as the downloaded refpolicy location."
  (selinux-mode--write-cache-file-atomic
   (selinux-mode--saved-refpolicy-directory-file)
   (lambda (tmp)
     (with-temp-file tmp
       (insert directory "\n")))))

(defun selinux-mode--default-refpolicy-directory ()
  "Return the first existing refpolicy source directory, if any."
  (let* ((saved (selinux-mode--saved-refpolicy-directory))
         (candidates
          (append
           (when saved (list (expand-file-name saved)))
           (mapcar #'expand-file-name
                   `("~/git/hardened-refpolicy"
                     "~/git/refpolicy"
                     "~/hardened-refpolicy"
                     "~/refpolicy"
                     "~/src/refpolicy"
                     "/usr/src/refpolicy"
                     "/usr/share/selinux/refpolicy"
                     ,(expand-file-name
                       "refpolicy"
                       (selinux-mode--default-cache-directory)))))))
    (cl-find-if (lambda (directory) (file-directory-p directory))
                candidates)))

(defcustom selinux-mode-refpolicy-directory
  (selinux-mode--default-refpolicy-directory)
  "Directory or list of directories containing a refpolicy source tree.

Policy source files (`.te', `.if', `.fc', `.spt', `.cil') below these
directories are searched for types and file contexts in addition to
the current project/buffer and the installed policy contexts under
`/etc/selinux/<SELINUXTYPE>/contexts/files/'.  Set to nil to disable.
Changing this value does not update cached data immediately; run
`selinux-mode-refresh-cache'."
  :type '(choice (const :tag "None" nil)
                 directory
                 (repeat :tag "Directories" directory))
  :group 'selinux-mode)

(defcustom selinux-mode-refpolicy-repository
  "https://github.com/SELinuxProject/refpolicy.git"
  "Git repository used when downloading SELinux reference policy."
  :type 'string
  :group 'selinux-mode)

(defcustom selinux-mode-offer-refpolicy-download t
  "When non-nil, offer to download refpolicy if no policy data is found."
  :type 'boolean
  :group 'selinux-mode)

(defcustom selinux-mode-cache-directory
  (expand-file-name "data/selinux-mode" user-emacs-directory)
  "Directory used to cache parsed policy data."
  :type 'directory
  :group 'selinux-mode)

(defcustom selinux-mode-async-load t
  "When non-nil, load policy data asynchronously in interactive sessions.

Disk caches are still read synchronously because they are small and fast.
In batch sessions loading is synchronous so results are deterministic."
  :type 'boolean
  :group 'selinux-mode)

(defcustom selinux-mode-indent-offset 8
  "Indentation width in columns for m4 SELinux policy blocks.
Reference policy (`.te', `.if', `.spt') uses hard tabs, one per nesting
level, conventionally displayed as 8 columns."
  :type 'integer
  :group 'selinux-mode)

(defcustom selinux-mode-cil-indent-offset 4
  "Indentation width in columns per paren level for CIL files.
Refpolicy CIL examples use spaces with 4-column indentation."
  :type 'integer
  :group 'selinux-mode)

(defcustom selinux-mode-external-change-check-interval 1.0
  "Seconds between checks for external policy file changes.
When non-nil, cached policy data is revalidated lazily at most once per
this interval when completing, looking up docs, or jumping to definitions.
Only files whose modification time/size changed are reparsed.  Set to nil
to disable periodic checks (use `selinux-mode-refresh-cache' manually)."
  :type '(choice (const :tag "Disabled" nil) number)
  :group 'selinux-mode)

(cl-defstruct (selinux-mode-entry
               (:constructor selinux-mode-entry-create))
  name
  (kind "interface")
  file
  line
  column
  definition
  required
  documentation)

(defun selinux-mode--entry-required-p (entry)
  "Return non-nil if ENTRY is a declaration inside a require block."
  (and (recordp entry)
       (> (length entry) 7)
       (aref entry 7)))

(defun selinux-mode--entry-documentation (entry)
  "Return documentation string for ENTRY, or nil."
  (and (recordp entry)
       (> (length entry) 8)
       (aref entry 8)))

(defconst selinux-mode--interface-start-regexp
  (rx line-start (* (any " \t"))
      "interface(`"
      (group (+ (not (any "'"))))
      "',")
  "Regexp matching the start of a policy interface definition.")

(defconst selinux-mode--interface-end-regexp
  (rx line-start "')")
  "Regexp matching the closing line of a policy interface definition.")

(defconst selinux-mode--macro-start-regexp
  (rx line-start (* (any " \t"))
      "define(`"
      (group (+ (not (any "'"))))
      "',")
  "Regexp matching the start of a support macro definition.")

(defvar selinux-mode--index-cache nil
  "Cons cell of (DIRECTORY . HASH-TABLE) holding the definition index.")
(defvar selinux-mode--index-loading nil
  "Non-nil while the definition index is being built.")
(defvar selinux-mode--index-build-state nil
  "State plist for an in-progress idle index build.")
(defvar selinux-mode--index-build-timer nil
  "Timer used for incremental index building.")
(defvar selinux-mode--empty-index (make-hash-table :test #'equal)
  "Shared empty definition index used while the real index is loading.")
(defvar selinux-mode--policy-info-cache :unset
  "Cached policy symbol tables loaded from `seinfo' or disk cache.")
(defvar selinux-mode--policy-info-source nil
  "Source of current policy info: `seinfo', `source', or nil.")
(defvar selinux-mode--policy-info-settings-used nil
  "Settings used when policy info was last loaded.")
(defvar selinux-mode--boolean-defaults-cache nil
  "Cached map of refpolicy boolean names to default values.")
(defvar selinux-mode--modules-info-cache nil
  "Cached metadata parsed from refpolicy `modules.conf'.")
(defvar selinux-mode--policy-info-loading nil
  "Non-nil while a background `seinfo' process is running.")
(defvar selinux-mode--policy-info-process nil
  "Process object for the background `seinfo' load.")
(defvar selinux-mode--auto-include-directories-cache :unset
  "Cached result of automatic policy include directory detection.")
(defvar selinux-mode--local-types-cache nil
  "Cache of type declarations from the current project and buffer.")
(defvar selinux-mode--fc-regex-cache nil
  "Cache of `.fc' path regexes per type.")
(defvar selinux-mode--refpolicy-types-cache nil
  "Shared cache of type declarations from the configured refpolicy tree.")
(defvar selinux-mode--refpolicy-warm-state nil
  "State plist for an in-progress idle warm of the refpolicy cache.")
(defvar selinux-mode--refpolicy-warm-timer nil
  "Timer used for incrementally warming the refpolicy cache.")
(defvar selinux-mode--refpolicy-check-timer nil
  "Idle timer for background validation of the refpolicy cache.")
(defvar selinux-mode--refpolicy-validate-state nil
  "State plist for an in-progress incremental refpolicy validation.")
(defvar selinux-mode--refpolicy-validate-timer nil
  "Idle timer used for incremental refpolicy cache validation.")
(defvar selinux-mode--background-step-budget 0.012
  "Seconds of work allowed per idle background cache step.")
(defvar selinux-mode--refpolicy-download-prompted nil
  "Non-nil once the missing-policy download offer was shown this session.")
(defvar selinux-mode--shared-fc-regex-cache nil
  "Shared cache of refpolicy and installed `.fc' path regexes.")
(defvar selinux-mode--permission-set-expansion-cache nil
  "Cache mapping permission set names to (DEFINITION . PERMISSIONS).")
(defvar selinux-mode--permission-set-class-cache nil
  "Cache mapping object classes to (SIGNATURE . PERMISSION-SET-NAMES).")
(defvar selinux-mode--policy-kind-cache nil
  "Cache mapping policy symbol names to their `seinfo' kinds.")
(defvar selinux-mode--completion-candidate-cache nil
  "Cache of precomputed completion candidate lists.")
(defvar selinux-mode--completion-warm-timer nil
  "Idle timer used to precompute completion candidate lists.")
(defvar selinux-mode--pending-type-names nil
  "List of newly seen `_t' identifiers awaiting async classification.")
(defvar selinux-mode--type-classification-timer nil
  "Idle timer used to classify newly seen `_t' identifiers.")

(defconst selinux-mode--distro-include-directories
  '((("gentoo")
     . ("/usr/share/selinux/mcs/include"
        "/usr/share/selinux/strict/include"
        "/usr/share/selinux/targeted/include"
        "/usr/share/selinux/refpolicy/include"
        "/usr/share/selinux/devel/include"))
    (("fedora" "rhel" "centos" "rocky" "almalinux" "ol" "amzn" "scientific")
     . ("/usr/share/selinux/devel/include"
        "/usr/share/selinux/targeted/include"
        "/usr/share/selinux/mls/include"))
    (("debian" "ubuntu" "linuxmint" "pop" "raspbian")
     . ("/usr/share/selinux/devel/include"
        "/usr/share/selinux/default/include"
        "/usr/share/selinux/refpolicy/include"
        "/usr/share/selinux/targeted/include"))
    (("suse" "sles" "sled" "opensuse" "opensuse-leap" "opensuse-tumbleweed")
     . ("/usr/share/selinux/devel/include"
        "/usr/share/selinux/refpolicy/include"
        "/usr/share/selinux/targeted/include"))
    (("arch" "manjaro" "endeavouros")
     . ("/usr/share/selinux/refpolicy/include"
        "/usr/share/selinux/devel/include"
        "/usr/share/selinux/targeted/include"))
    (("alpine")
     . ("/usr/share/selinux/devel/include"
        "/usr/share/selinux/refpolicy/include"
        "/usr/share/selinux/targeted/include")))
  "Alist mapping distribution IDs to candidate policy include directories.")

(defconst selinux-mode--generic-include-directories
  '("/usr/share/selinux/devel/include"
    "/usr/share/selinux/refpolicy/include"
    "/usr/share/selinux/targeted/include"
    "/usr/share/selinux/mcs/include"
    "/usr/share/selinux/strict/include"
    "/usr/share/selinux/default/include"
    "/usr/share/selinux/mls/include"
    "/usr/share/selinux/include")
  "Fallback policy include directories checked regardless of distribution.")

(defun selinux-mode--read-os-release ()
  "Return an alist of fields from `/etc/os-release' or `/usr/lib/os-release'."
  (let ((file (or (and (file-readable-p "/etc/os-release") "/etc/os-release")
                  (and (file-readable-p "/usr/lib/os-release")
                       "/usr/lib/os-release"))))
    (when file
      (with-temp-buffer
        (insert-file-contents file)
        (let (fields)
          (dolist (line (split-string (buffer-string) "\n" t))
            (setq line (replace-regexp-in-string "\r\\'" "" line))
            (when (string-match
                   "\\`\\([A-Za-z_][A-Za-z0-9_]*\\)=\\(.*\\)\\'" line)
              (let ((value (match-string 2 line)))
                (when (and (>= (length value) 2)
                           (string-prefix-p "\"" value)
                           (string-suffix-p "\"" value))
                  (setq value (substring value 1 -1)))
                (push (cons (downcase (match-string 1 line)) value)
                      fields))))
          fields)))))

(defun selinux-mode--selinux-type ()
  "Return the active SELINUXTYPE from `/etc/selinux/config', or nil."
  (when (file-readable-p "/etc/selinux/config")
    (with-temp-buffer
      (insert-file-contents "/etc/selinux/config")
      (goto-char (point-min))
      (when (re-search-forward
             "^[ \t]*SELINUXTYPE[ \t]*=[ \t]*\"?\\([^\" \t\n]+\\)\"?"
             nil t)
        (match-string-no-properties 1)))))

(defun selinux-mode--installed-context-files ()
  "Return installed SELinux file-context files under `/etc/selinux'."
  (let* ((selinuxtype (selinux-mode--selinux-type))
         (directories
          (if selinuxtype
              (list (expand-file-name
                     (format "/etc/selinux/%s/contexts/files" selinuxtype)))
            (sort (file-expand-wildcards "/etc/selinux/*/contexts/files")
                  #'string<)))
         files)
    (dolist (directory directories)
      (dolist (name '("file_contexts" "file_contexts.local"
                      "file_contexts.homedirs"))
        (let ((file (expand-file-name name directory)))
          (when (and (file-readable-p file)
                     (> (file-attribute-size (file-attributes file)) 0))
            (push file files)))))
    (nreverse files)))

(defun selinux-mode--flask-policy-file-p (file)
  "Return non-nil if FILE is a flask class/access-vector source file."
  (member (file-name-nondirectory file)
          '("security_classes" "access_vectors")))

(defun selinux-mode--boolean-policy-file-p (file)
  "Return non-nil if FILE is a global boolean/tunable source file."
  (member (file-name-nondirectory file)
          '("global_booleans" "global_tunables")))

(defun selinux-mode--refpolicy-config-file-p (file)
  "Return non-nil if FILE is a refpolicy non-module policy/config file."
  (member (file-name-nondirectory file)
          '("security_classes" "access_vectors" "initial_sids"
            "global_booleans" "global_tunables" "policy_capabilities"
            "context_defaults" "constraints" "mls" "mcs" "users"
            "booleans.conf" "modules.conf")))

(defun selinux-mode--policy-file-name-p (file)
  "Return non-nil if FILE can contain policy source declarations."
  (or (member (downcase (or (file-name-extension file) ""))
              '("te" "if" "fc" "spt" "cil"))
      (selinux-mode--flask-policy-file-p file)
      (selinux-mode--boolean-policy-file-p file)
      (selinux-mode--refpolicy-config-file-p file)))

(defun selinux-mode--refpolicy-directories ()
  "Return configured refpolicy directories."
  (let ((value selinux-mode-refpolicy-directory))
    (mapcar #'expand-file-name
            (if (listp value) value (list value)))))

(defun selinux-mode--refpolicy-policy-files ()
  "Return policy files below the configured refpolicy directories."
  (delete-dups
   (sort
    (mapcan
     (lambda (directory)
       (when (file-directory-p directory)
         (directory-files-recursively
          directory
          "\\.\\(?:te\\|if\\|fc\\|spt\\|cil\\)\\'\\|\\(?:security_classes\\|access_vectors\\|initial_sids\\|global_booleans\\|global_tunables\\|policy_capabilities\\|users\\)\\'")))
     (selinux-mode--refpolicy-directories))
    #'string<)))

(defun selinux-mode--policy-data-available-p ()
  "Return non-nil if any policy reference data exists in configured paths."
  (and (or (selinux-mode--interface-files
            (selinux-mode--include-directories))
           (selinux-mode--refpolicy-policy-files)
           (selinux-mode--installed-context-files))
       t))

(defun selinux-mode--refpolicy-source-available-p ()
  "Return non-nil if a configured refpolicy tree contains policy files."
  (not (null (selinux-mode--refpolicy-policy-files))))

(defun selinux-mode--looks-like-refpolicy-directory-p (directory)
  "Return non-nil if DIRECTORY looks like a refpolicy source checkout."
  (and (file-directory-p directory)
       (file-directory-p (expand-file-name "policy" directory))
       (file-exists-p
        (expand-file-name "policy/modules/kernel/kernel.te" directory))))

(defun selinux-mode--directory-nonempty-p (directory)
  "Return non-nil if DIRECTORY exists and has entries other than ., .."
  (and (file-directory-p directory)
       (cl-some (lambda (entry)
                  (not (member entry '("." ".."))))
                (directory-files directory))))

(defun selinux-mode--save-custom-variable (symbol value)
  "Set SYMBOL to VALUE and save it when `custom-file' is writable."
  (customize-set-variable symbol value)
  (when custom-file
    (ignore-errors
      (customize-save-variable symbol value))))

(defun selinux-mode--configure-downloaded-refpolicy (directory)
  "Use DIRECTORY as refpolicy source and rebuild policy caches."
  (let* ((target (directory-file-name (expand-file-name directory)))
         (need-include
          (null (selinux-mode--interface-files
                 (selinux-mode--include-directories)))))
    (selinux-mode--save-custom-variable
     'selinux-mode-refpolicy-directory target)
    (when need-include
      (selinux-mode--save-custom-variable
       'selinux-mode-include-directory target))
    (selinux-mode--write-saved-refpolicy-directory target)
    (setq selinux-mode--auto-include-directories-cache :unset)
    (selinux-mode--reset-policy-caches)
    (let ((directories (selinux-mode--include-directories)))
      (if selinux-mode-async-load
          (selinux-mode--start-index-build directories)
        (selinux-mode--load-index-sync directories)))
    (if noninteractive
        (selinux-mode--post-source-change)
      (run-with-idle-timer 0.1 nil #'selinux-mode--post-source-change))
    target))

;;;###autoload
(defun selinux-mode-download-refpolicy (directory)
  "Download SELinux reference policy into DIRECTORY and configure it.
The directory is used for subsequent policy reference data lookups.
When called interactively, prompt for DIRECTORY first."
  (interactive
   (list (read-directory-name
          "Download SELinux refpolicy into: "
          (expand-file-name "refpolicy" selinux-mode-cache-directory))))
  (let* ((target (directory-file-name (expand-file-name directory)))
         (git (executable-find "git")))
    (unless git
      (user-error "Git is not installed; cannot download SELinux refpolicy"))
    (cond
     ((selinux-mode--looks-like-refpolicy-directory-p target)
      (selinux-mode--configure-downloaded-refpolicy target)
      (message "selinux-mode: using existing refpolicy at %s" target))
     ((selinux-mode--directory-nonempty-p target)
      (user-error "Download directory is not empty: %s" target))
     ((and (file-exists-p target) (not (file-directory-p target)))
      (user-error "Download path exists and is not a directory: %s" target))
     (t
      (make-directory (file-name-directory target) t)
      (let ((buffer (generate-new-buffer " *selinux-refpolicy-download*"))
            (target-existed (file-directory-p target)))
        (message "selinux-mode: downloading SELinux refpolicy to %s..."
                 target)
        (make-process
         :name "selinux-mode-refpolicy-download"
         :buffer buffer
         :command (list git "clone" "--depth" "1"
                        selinux-mode-refpolicy-repository target)
         :sentinel
         (lambda (proc _event)
           (when (memq (process-status proc) '(exit signal))
             (let* ((success
                     (and (eq (process-status proc) 'exit)
                          (zerop (process-exit-status proc))))
                    (output
                     (with-current-buffer (process-buffer proc)
                       (string-trim (buffer-string)))))
               (if success
                   (progn
                     (selinux-mode--configure-downloaded-refpolicy target)
                     (message
                      "selinux-mode: downloaded refpolicy to %s" target))
                 (when (file-directory-p target)
                   (ignore-errors (delete-directory target t))
                   (when target-existed
                     (ignore-errors (make-directory target t))))
                 (message
                  "selinux-mode: refpolicy download failed: %s" output))
               (when (buffer-live-p (process-buffer proc))
                 (kill-buffer (process-buffer proc))))))))))))

(defun selinux-mode--maybe-offer-refpolicy-download ()
  "Offer to download refpolicy when no policy reference data is found."
  (when (and selinux-mode-offer-refpolicy-download
             (not noninteractive)
             (not selinux-mode--refpolicy-download-prompted))
    (setq selinux-mode--refpolicy-download-prompted t)
    (let ((has-data (selinux-mode--policy-data-available-p))
          (has-refpolicy (selinux-mode--refpolicy-source-available-p)))
      (cond
       ((not has-data)
        (when (yes-or-no-p
               "No SELinux policy data found. Download SELinux refpolicy? ")
          (call-interactively #'selinux-mode-download-refpolicy)))
       ((not has-refpolicy)
        (when (yes-or-no-p
               "SELinux refpolicy source not found; it is recommended for full reference data without seinfo. Download SELinux refpolicy? ")
          (call-interactively #'selinux-mode-download-refpolicy)))))))

(defun selinux-mode--format-source-directories (directories)
  "Format DIRECTORY list for a cache message, or (none)."
  (if directories
      (mapconcat #'identity directories ", ")
    "(none)"))

(defun selinux-mode--installed-context-directories ()
  "Return directories holding installed SELinux file-context files."
  (delete-dups
   (mapcar #'file-name-directory (selinux-mode--installed-context-files))))

(defun selinux-mode--configured-sources-summary ()
  "Return a summary string of configured policy/context source directories."
  (format "include: %s; refpolicy: %s; installed contexts: %s"
          (selinux-mode--format-source-directories
           (selinux-mode--include-directories))
          (selinux-mode--format-source-directories
           (selinux-mode--refpolicy-directories))
          (selinux-mode--format-source-directories
           (selinux-mode--installed-context-directories))))

(defun selinux-mode--distro-ids ()
  "Return distribution identifiers for the current system, if known."
  (let* ((release (selinux-mode--read-os-release))
         (id (cdr (assoc "id" release)))
         (likes (split-string (or (cdr (assoc "id_like" release)) "")
                              "[ \t]+" t))
         (fallback
          (cond ((file-exists-p "/etc/gentoo-release") "gentoo")
                ((file-exists-p "/etc/arch-release") "arch")
                ((file-exists-p "/etc/alpine-release") "alpine")
                ((file-exists-p "/etc/redhat-release") "rhel")
                ((file-exists-p "/etc/debian_version") "debian")
                ((or (file-exists-p "/etc/SuSE-release")
                     (file-exists-p "/etc/suse-release"))
                 "suse"))))
    (delete-dups (delq nil (append (list id) likes (list fallback))))))

(defun selinux-mode--distro-include-candidates ()
  "Return candidate policy include directories for the current distribution."
  (let (directories)
    (dolist (id (selinux-mode--distro-ids))
      (dolist (entry selinux-mode--distro-include-directories)
        (when (member id (car entry))
          (setq directories (append directories (cdr entry))))))
    (delete-dups directories)))

(defun selinux-mode--detect-include-directories ()
  "Return the detected policy include directory, or nil.
Considers the active SELINUXTYPE, distribution-specific paths, any
`/usr/share/selinux/*/include' directories, and generic fallbacks in
that order, returning the first that exists."
  (let* ((selinuxtype (selinux-mode--selinux-type))
         (type-candidates
          (when selinuxtype
            (list (expand-file-name
                   (format "/usr/share/selinux/%s/include" selinuxtype))
                  (expand-file-name
                   (format "/etc/selinux/%s/include" selinuxtype)))))
         (wildcard
          (sort (file-expand-wildcards "/usr/share/selinux/*/include")
                #'string<))
         (candidates
          (delete-dups
           (mapcar #'expand-file-name
                   (append type-candidates
                           (selinux-mode--distro-include-candidates)
                           wildcard
                           selinux-mode--generic-include-directories)))))
    (when-let* ((existing (cl-find-if #'file-directory-p candidates)))
      (list existing))))

(defun selinux-mode--auto-include-directories ()
  "Return cached automatically detected policy include directories."
  (when (eq selinux-mode--auto-include-directories-cache :unset)
    (setq selinux-mode--auto-include-directories-cache
          (selinux-mode--detect-include-directories)))
  selinux-mode--auto-include-directories-cache)

(defun selinux-mode--cache-file (name)
  "Return cache file NAME under `selinux-mode-cache-directory'."
  (expand-file-name name (expand-file-name selinux-mode-cache-directory)))

(defun selinux-mode--ensure-cache-directory ()
  "Ensure the cache directory exists."
  (ignore-errors
    (make-directory (expand-file-name selinux-mode-cache-directory) t)))

(defvar selinux-mode--cache-max-file-size (* 32 1024 1024)
  "Maximum size in bytes of a cache file accepted by the JSON reader.")

(defvar selinux-mode--cache-max-string-length (* 8 1024 1024)
  "Maximum length of a string accepted in a cache payload.")

(defun selinux-mode--cache-string-p (value)
  "Return non-nil if VALUE is an acceptable cache string."
  (and (stringp value)
       (<= (length value) selinux-mode--cache-max-string-length)))

(defun selinux-mode--cache-json-available-p ()
  "Return non-nil when built-in JSON serialization is available."
  (and (fboundp 'json-parse-buffer)
       (fboundp 'json-serialize)
       (or (not (fboundp 'json-available-p))
           (json-available-p))))

(defun selinux-mode--read-cache-json-file (file)
  "Read one JSON cache object from FILE, or return nil."
  (when (selinux-mode--cache-json-available-p)
    (let ((attributes (file-attributes file)))
      (when (and attributes
                 (<= (file-attribute-size attributes)
                     selinux-mode--cache-max-file-size))
        (with-temp-buffer
          (set-buffer-multibyte nil)
          (let ((coding-system-for-read 'no-conversion))
            (insert-file-contents file))
          (goto-char (point-min))
          (let ((object (json-parse-buffer
                         :object-type 'hash-table
                         :array-type 'array
                         :null-object nil
                         :false-object nil)))
            (skip-chars-forward " \t\r\n")
            (unless (eobp)
              (error "Trailing data in cache file"))
            object))))))

(defun selinux-mode--cache-json-serialize (object)
  "Serialize OBJECT to unibyte UTF-8 JSON bytes."
  (let ((encoded (json-serialize object)))
    (if (multibyte-string-p encoded)
        (encode-coding-string encoded 'utf-8 t)
      encoded)))

(defun selinux-mode--write-cache-json-file (file object)
  "Write JSON OBJECT to cache FILE atomically."
  (selinux-mode--write-cache-file-atomic
   file
   (lambda (tmp)
     (let ((encoded (selinux-mode--cache-json-serialize object))
           (coding-system-for-write 'no-conversion))
       (with-temp-file tmp
         (set-buffer-multibyte nil)
         (insert encoded "\n"))))))

(defun selinux-mode--cache-json-check-object (object keys)
  "Require OBJECT to be a JSON object with exactly KEYS."
  (unless (hash-table-p object)
    (error "JSON cache payload must be an object"))
  (let ((missing (make-symbol "missing")))
    (unless (= (hash-table-count object) (length keys))
      (error "Unexpected JSON cache keys"))
    (dolist (key keys)
      (when (eq (gethash key object missing) missing)
        (error "Missing JSON cache key: %s" key)))))

(defun selinux-mode--cache-json-decoded-string (value)
  "Return VALUE if it is an acceptable cache string, else signal an error."
  (unless (selinux-mode--cache-string-p value)
    (error "Invalid string in JSON cache"))
  value)

(defun selinux-mode--cache-json-decoded-optional-string (value)
  "Return VALUE if it is an acceptable cache string or nil."
  (cond
   ((null value) nil)
   ((selinux-mode--cache-string-p value) value)
   (t (error "Invalid optional string in JSON cache"))))

(defun selinux-mode--cache-json-decode-string-list (value)
  "Decode JSON string array VALUE into a list of strings."
  (unless (vectorp value)
    (error "JSON cache string list must be an array"))
  (mapcar (lambda (item)
            (selinux-mode--cache-json-decoded-string item))
          (append value nil)))

(defun selinux-mode--cache-json-encode-fingerprint (value)
  "Encode fingerprint VALUE for JSON."
  (if (and (consp value)
           (numberp (car value))
           (numberp (cdr value)))
      (vector (car value) (cdr value))
    :null))

(defun selinux-mode--cache-json-decode-fingerprint (value)
  "Decode JSON fingerprint VALUE into nil or a (SIZE . MTIME) pair."
  (cond
   ((null value) nil)
   ((and (vectorp value)
         (= (length value) 2)
         (numberp (aref value 0))
         (numberp (aref value 1)))
    (cons (aref value 0) (aref value 1)))
   (t (error "Invalid fingerprint in JSON cache"))))

(defun selinux-mode--cache-json-encode-file-fingerprints (value)
  "Encode file fingerprint list VALUE for JSON."
  (vconcat
   (mapcar
    (lambda (entry)
      (vector (car entry)
              (selinux-mode--cache-json-encode-fingerprint (cdr entry))))
    value)))

(defun selinux-mode--cache-json-decode-file-fingerprints (value)
  "Decode JSON file fingerprint array VALUE."
  (unless (vectorp value)
    (error "JSON cache file fingerprints must be an array"))
  (mapcar
   (lambda (row)
     (unless (and (vectorp row) (= (length row) 2))
       (error "Invalid JSON file fingerprint entry"))
     (cons (selinux-mode--cache-json-decoded-string (aref row 0))
           (selinux-mode--cache-json-decode-fingerprint (aref row 1))))
   (append value nil)))

(defun selinux-mode--cache-json-encode-entries (entries)
  "Encode declaration ENTRIES for JSON."
  (vconcat
   (mapcar
    (lambda (entry)
      (vector (nth 0 entry)
              (nth 1 entry)
              (nth 2 entry)
              (nth 3 entry)
              (nth 4 entry)
              (or (nth 5 entry) :null)
              (if (nth 6 entry) t :null)
              (or (nth 7 entry) :null)))
    entries)))

(defun selinux-mode--cache-json-decode-entries (value)
  "Decode JSON declaration entry array VALUE."
  (unless (vectorp value)
    (error "JSON cache entries must be an array"))
  (mapcar
   (lambda (row)
     (unless (and (vectorp row) (= (length row) 8))
       (error "Invalid JSON cache entry row"))
     (list (aref row 0)
           (aref row 1)
           (aref row 2)
           (aref row 3)
           (aref row 4)
           (aref row 5)
           (aref row 6)
           (aref row 7)))
   (append value nil)))

(defun selinux-mode--cache-json-encode-permission-lists (entries)
  "Encode permission-class/owner ENTRIES for JSON."
  (vconcat
   (mapcar (lambda (entry) (vconcat entry)) entries)))

(defun selinux-mode--cache-json-decode-permission-lists (value)
  "Decode JSON permission-class/owner array VALUE."
  (unless (vectorp value)
    (error "JSON cache permission lists must be an array"))
  (mapcar
   (lambda (row)
     (unless (and (vectorp row) (> (length row) 0))
       (error "Invalid JSON permission list entry"))
     (mapcar (lambda (item)
               (selinux-mode--cache-json-decoded-string item))
             (append row nil)))
   (append value nil)))

(defun selinux-mode--cache-json-encode-index (payload)
  "Encode index cache PAYLOAD for JSON."
  (let ((object (make-hash-table :test #'equal)))
    (puthash "kind" "index" object)
    (puthash "version" (plist-get payload :version) object)
    (puthash "directories"
             (vconcat (plist-get payload :directories))
             object)
    (puthash "files"
             (selinux-mode--cache-json-encode-file-fingerprints
              (plist-get payload :files))
             object)
    (puthash "entries"
             (selinux-mode--cache-json-encode-entries
              (plist-get payload :entries))
             object)
    object))

(defun selinux-mode--cache-json-decode-index (object)
  "Decode JSON index cache OBJECT to a canonical payload."
  (selinux-mode--cache-json-check-object
   object '("kind" "version" "directories" "files" "entries"))
  (unless (equal (gethash "kind" object) "index")
    (error "Unexpected JSON cache kind"))
  (list :version (gethash "version" object)
        :directories
        (selinux-mode--cache-json-decode-string-list
         (gethash "directories" object))
        :files
        (selinux-mode--cache-json-decode-file-fingerprints
         (gethash "files" object))
        :entries
        (selinux-mode--cache-json-decode-entries
         (gethash "entries" object))))

(defun selinux-mode--cache-json-encode-policy-info (data)
  "Encode policy-info cache DATA for JSON."
  (let ((object (make-hash-table :test #'equal)))
    (puthash "kind" "seinfo" object)
    (puthash "version" (plist-get data :version) object)
    (puthash "program" (plist-get data :program) object)
    (puthash "policy-file"
             (or (plist-get data :policy-file) :null)
             object)
    (puthash "fingerprint"
             (selinux-mode--cache-json-encode-fingerprint
              (plist-get data :fingerprint))
             object)
    (dolist (spec '(("types" . :types)
                    ("attributes" . :attributes)
                    ("roles" . :roles)
                    ("users" . :users)
                    ("booleans" . :booleans)
                    ("classes" . :classes)
                    ("permissions" . :permissions)))
      (puthash (car spec)
               (vconcat (plist-get data (cdr spec)))
               object))
    (puthash "permission-classes"
             (selinux-mode--cache-json-encode-permission-lists
              (plist-get data :permission-classes))
             object)
    (puthash "permission-owners"
             (selinux-mode--cache-json-encode-permission-lists
              (plist-get data :permission-owners))
             object)
    object))

(defun selinux-mode--cache-json-decode-policy-info (object)
  "Decode JSON policy-info cache OBJECT to a canonical payload."
  (selinux-mode--cache-json-check-object
   object
   '("kind" "version" "program" "policy-file" "fingerprint"
     "types" "attributes" "roles" "users" "booleans" "classes"
     "permissions" "permission-classes" "permission-owners"))
  (unless (equal (gethash "kind" object) "seinfo")
    (error "Unexpected JSON cache kind"))
  (list :version (gethash "version" object)
        :program
        (selinux-mode--cache-json-decoded-string
         (gethash "program" object))
        :policy-file
        (selinux-mode--cache-json-decoded-optional-string
         (gethash "policy-file" object))
        :fingerprint
        (selinux-mode--cache-json-decode-fingerprint
         (gethash "fingerprint" object))
        :types
        (selinux-mode--cache-json-decode-string-list
         (gethash "types" object))
        :attributes
        (selinux-mode--cache-json-decode-string-list
         (gethash "attributes" object))
        :roles
        (selinux-mode--cache-json-decode-string-list
         (gethash "roles" object))
        :users
        (selinux-mode--cache-json-decode-string-list
         (gethash "users" object))
        :booleans
        (selinux-mode--cache-json-decode-string-list
         (gethash "booleans" object))
        :classes
        (selinux-mode--cache-json-decode-string-list
         (gethash "classes" object))
        :permissions
        (selinux-mode--cache-json-decode-string-list
         (gethash "permissions" object))
        :permission-classes
        (selinux-mode--cache-json-decode-permission-lists
         (gethash "permission-classes" object))
        :permission-owners
        (selinux-mode--cache-json-decode-permission-lists
         (gethash "permission-owners" object))))

(defun selinux-mode--cache-json-encode-refpolicy (payload)
  "Encode refpolicy declaration cache PAYLOAD for JSON."
  (let ((object (make-hash-table :test #'equal)))
    (puthash "kind" "refpolicy" object)
    (puthash "version" (plist-get payload :version) object)
    (puthash "directories"
             (vconcat (plist-get payload :directories))
             object)
    (puthash "files"
             (vconcat (plist-get payload :files))
             object)
    (puthash "tokens"
             (vconcat
              (mapcar
               (lambda (pair)
                 (vector (nth 0 pair)
                         (selinux-mode--cache-json-encode-fingerprint
                          (nth 2 pair))))
               (plist-get payload :tokens)))
             object)
    (puthash "entries"
             (selinux-mode--cache-json-encode-entries
              (plist-get payload :entries))
             object)
    object))

(defun selinux-mode--cache-json-decode-refpolicy (object)
  "Decode JSON refpolicy cache OBJECT to a canonical payload."
  (selinux-mode--cache-json-check-object
   object
   '("kind" "version" "directories" "files" "tokens" "entries"))
  (unless (equal (gethash "kind" object) "refpolicy")
    (error "Unexpected JSON cache kind"))
  (let ((tokens (gethash "tokens" object)))
    (unless (vectorp tokens)
      (error "JSON cache tokens must be an array"))
    (list :version (gethash "version" object)
          :directories
          (selinux-mode--cache-json-decode-string-list
           (gethash "directories" object))
          :files
          (selinux-mode--cache-json-decode-string-list
           (gethash "files" object))
          :tokens
          (mapcar
           (lambda (row)
             (unless (and (vectorp row) (= (length row) 2))
               (error "Invalid JSON token entry"))
             (list (selinux-mode--cache-json-decoded-string
                    (aref row 0))
                   'file
                   (selinux-mode--cache-json-decode-fingerprint
                    (aref row 1))))
           (append tokens nil))
          :entries
          (selinux-mode--cache-json-decode-entries
           (gethash "entries" object)))))

(defun selinux-mode--cache-list-of-strings-p (value)
  "Return non-nil if VALUE is a proper list of strings."
  (and (proper-list-p value)
       (cl-every #'selinux-mode--cache-string-p value)))

(defun selinux-mode--cache-fingerprint-p (value)
  "Return non-nil if VALUE is nil or a (SIZE . MTIME) fingerprint."
  (or (null value)
      (and (consp value)
           (numberp (car value))
           (numberp (cdr value)))))

(defun selinux-mode--cache-file-fingerprints-p (value)
  "Return non-nil if VALUE is a list of (FILE . FINGERPRINT) pairs."
  (and (proper-list-p value)
       (cl-every
        (lambda (entry)
          (and (consp entry)
               (selinux-mode--cache-string-p (car entry))
               (selinux-mode--cache-fingerprint-p (cdr entry))))
        value)))

(defun selinux-mode--cache-entry-list-p (entry)
  "Return non-nil if ENTRY is a serialized declaration entry list."
  (and (proper-list-p entry)
       (= (length entry) 8)
       (selinux-mode--cache-string-p (nth 0 entry))
       (selinux-mode--cache-string-p (nth 1 entry))
       (selinux-mode--cache-string-p (nth 2 entry))
       (integerp (nth 3 entry))
       (integerp (nth 4 entry))
       (or (null (nth 5 entry))
           (selinux-mode--cache-string-p (nth 5 entry)))
       (or (null (nth 6 entry))
           (eq (nth 6 entry) t))
       (or (null (nth 7 entry))
           (selinux-mode--cache-string-p (nth 7 entry)))))

(defun selinux-mode--cache-index-payload-p (payload directories)
  "Return non-nil if PAYLOAD is a valid index cache for DIRECTORIES."
  (and (proper-list-p payload)
       (equal (plist-get payload :version) 9)
       (plist-member payload :directories)
       (plist-member payload :files)
       (plist-member payload :entries)
       (selinux-mode--cache-list-of-strings-p
        (plist-get payload :directories))
       (equal (plist-get payload :directories) directories)
       (selinux-mode--cache-file-fingerprints-p
        (plist-get payload :files))
       (let ((entries (plist-get payload :entries)))
         (and (proper-list-p entries)
              (cl-every #'selinux-mode--cache-entry-list-p entries)))))

(defun selinux-mode--cache-policy-info-payload-p (data)
  "Return non-nil if DATA is a valid policy-info cache payload."
  (and (proper-list-p data)
       (equal (plist-get data :version) 2)
       (plist-member data :program)
       (plist-member data :policy-file)
       (plist-member data :fingerprint)
       (selinux-mode--cache-string-p (plist-get data :program))
       (or (null (plist-get data :policy-file))
           (selinux-mode--cache-string-p (plist-get data :policy-file)))
       (selinux-mode--cache-fingerprint-p
        (plist-get data :fingerprint))
       (cl-every
        (lambda (key)
          (and (plist-member data key)
               (selinux-mode--cache-list-of-strings-p
                (plist-get data key))))
        '(:types :attributes :roles :users :booleans :classes :permissions))
       (cl-every
        (lambda (key)
          (let ((value (plist-get data key)))
            (and (plist-member data key)
                 (proper-list-p value)
                 (cl-every
                  (lambda (entry)
                    (and (consp entry)
                         (selinux-mode--cache-string-p (car entry))
                         (selinux-mode--cache-list-of-strings-p
                          (cdr entry))))
                  value))))
        '(:permission-classes :permission-owners))))

(defun selinux-mode--cache-refpolicy-payload-p (payload directories)
  "Return non-nil if PAYLOAD is a valid refpolicy cache for DIRECTORIES."
  (and (proper-list-p payload)
       (equal (plist-get payload :version) 3)
       (plist-member payload :directories)
       (plist-member payload :files)
       (plist-member payload :tokens)
       (plist-member payload :entries)
       (selinux-mode--cache-list-of-strings-p
        (plist-get payload :directories))
       (equal (plist-get payload :directories) directories)
       (selinux-mode--cache-list-of-strings-p
        (plist-get payload :files))
       (let ((tokens (plist-get payload :tokens)))
         (and (proper-list-p tokens)
              (cl-every
               (lambda (pair)
                 (and (proper-list-p pair)
                      (= (length pair) 3)
                      (selinux-mode--cache-string-p (nth 0 pair))
                      (eq (nth 1 pair) 'file)
                      (selinux-mode--cache-fingerprint-p
                       (nth 2 pair))))
               tokens)))
       (let ((entries (plist-get payload :entries)))
         (and (proper-list-p entries)
              (cl-every #'selinux-mode--cache-entry-list-p entries)))))

(defvar selinux-mode--cache-lock-timeout 1.0
  "Seconds to wait for a cache write lock before skipping the write.")

(defvar selinux-mode--cache-lock-stale-seconds 5.0
  "Seconds after which an abandoned cache lock file is considered stale.")

(defun selinux-mode--cache-lock-stale-p (lock)
  "Return non-nil if LOCK is an abandoned lock file."
  (let ((attributes (file-attributes lock)))
    (and attributes
         (let ((mtime (file-attribute-modification-time attributes)))
           (and mtime
                (> (- (float-time) (float-time mtime))
                   selinux-mode--cache-lock-stale-seconds))))))

(defun selinux-mode--acquire-cache-lock (file)
  "Acquire an exclusive lock file for FILE, returning its name or nil."
  (let* ((lock (concat file ".lock"))
         (deadline (+ (float-time) selinux-mode--cache-lock-timeout))
         (result nil))
    (while (not result)
      (when (and (file-exists-p lock)
                 (selinux-mode--cache-lock-stale-p lock))
        (ignore-errors (delete-file lock)))
      (condition-case nil
          (progn
            (write-region
             (format "%s %s %.3f\n"
                     (emacs-pid) (system-name) (float-time))
             nil lock nil 'silent nil 'excl)
            (setq result lock))
        (file-already-exists
         (if (>= (float-time) deadline)
             (setq result :busy)
           (sleep-for 0.02)))
        (error
         (setq result :busy))))
    (if (eq result :busy) nil result)))

(defun selinux-mode--release-cache-lock (lock)
  "Release cache lock file LOCK."
  (when (and (stringp lock)
             (file-exists-p lock))
    (ignore-errors (delete-file lock))))

(defun selinux-mode--write-cache-file-atomic (file writer)
  "Write FILE atomically via WRITER, using a unique temp file and lock.
WRITER is called with the temporary file name.  Return non-nil if the
target was replaced, nil if writing failed or the lock timed out."
  (let* ((directory (file-name-directory file))
         (base (file-name-nondirectory file))
         (tmp nil)
         (lock nil)
         (written nil))
    (condition-case nil
        (progn
          (unless (file-directory-p directory)
            (make-directory directory t))
          (setq tmp (make-temp-file
                     (expand-file-name (concat base ".tmp-") directory)))
          (funcall writer tmp)
          (setq lock (selinux-mode--acquire-cache-lock file))
          (when lock
            (rename-file tmp file t)
            (setq tmp nil
                  written t)))
      (error nil))
    (when tmp
      (ignore-errors (delete-file tmp)))
    (when lock
      (selinux-mode--release-cache-lock lock))
    written))

(defun selinux-mode--include-directories ()
  "Return the list of directories searched for policy headers."
  (let ((value selinux-mode-include-directory))
    (cond
     ((eq value 'auto)
      (selinux-mode--auto-include-directories))
     ((stringp value)
      (list (expand-file-name value)))
     ((listp value)
      (mapcar #'expand-file-name value))
     (t nil))))

(defun selinux-mode--cancel-index-build ()
  "Cancel any in-progress background index build."
  (when (timerp selinux-mode--index-build-timer)
    (cancel-timer selinux-mode--index-build-timer))
  (setq selinux-mode--index-build-timer nil
        selinux-mode--index-build-state nil
        selinux-mode--index-loading nil))

(defun selinux-mode--file-fingerprint (file)
  "Return a (SIZE . MTIME) fingerprint for FILE, or nil."
  (when (and file (file-exists-p file))
    (let ((attrs (file-attributes file)))
      (when attrs
        (cons (file-attribute-size attrs)
              (float-time (file-attribute-modification-time attrs)))))))

(defun selinux-mode--refontify-policy-buffers ()
  "Flush font-lock in all live `selinux-mode' buffers."
  (dolist (buffer (buffer-list))
    (when (buffer-live-p buffer)
      (with-current-buffer buffer
        (when (derived-mode-p 'selinux-mode)
          (font-lock-flush))))))

(defun selinux-mode-policy-buffer-p (&optional buffer)
  "Return non-nil if BUFFER (default current buffer) is a policy file."
  (with-current-buffer (or buffer (current-buffer))
    (let* ((file (or buffer-file-name
                     (and (buffer-name) (buffer-name))))
           (extension (and file (file-name-extension file))))
      (and extension
           (and (member (downcase extension)
                        (mapcar #'downcase selinux-mode-policy-extensions))
                t)))))

(defun selinux-mode--interface-files (&optional directories)
  "Return the sorted list of `.if' and `.spt' files under DIRECTORIES.
DIRECTORIES defaults to `selinux-mode--include-directories'."
  (delete-dups
   (sort
    (mapcan (lambda (directory)
              (when (file-directory-p directory)
                (directory-files-recursively
                 directory "\\.\\(?:if\\|spt\\)\\'")))
            (or directories (selinux-mode--include-directories)))
    #'string<)))

(defun selinux-mode--directory-fingerprint (directories)
  "Return a file/fingerprint list for the files under DIRECTORIES."
  (mapcar (lambda (file)
            (cons file (selinux-mode--file-fingerprint file)))
          (selinux-mode--interface-files directories)))

(defun selinux-mode--type-entries-in-buffer (file cil)
  "Return type declaration entries in the current buffer for FILE.
When CIL is non-nil, parse CIL `(type NAME)', `(typealias NAME)', and
`(typebounds PARENT CHILD)' forms; otherwise parse policy `type',
`typealias', and `typebounds' declarations."
  (save-excursion
    (goto-char (point-min))
    (let ((case-fold-search nil)
          (require-ranges (copy-sequence (selinux-mode--require-block-ranges)))
          (line-number 1)
          (last-position (point-min))
          entries)
      (cl-flet ((in-require-p
                 (position)
                 (while (and require-ranges
                             (<= (cdar require-ranges) position))
                   (setq require-ranges (cdr require-ranges)))
                 (and require-ranges
                      (>= position (caar require-ranges))
                      (< position (cdar require-ranges)))))
      (if cil
          (progn
            (goto-char (point-min))
            (let ((regexp
                   (concat "^[ \t]*(\\_<\\(type\\|typealias\\)\\_>[ \t]+"
                           "\\([A-Za-z_][A-Za-z0-9_]*\\)\\_>")))
              (while (re-search-forward regexp nil t)
                (let* ((start (match-beginning 0))
                       (name (match-string-no-properties 2))
                       (definition
                        (string-trim
                         (buffer-substring-no-properties
                          (line-beginning-position) (line-end-position))))
                       (column (save-excursion
                                 (goto-char start)
                                 (current-column))))
                  (setq line-number (+ line-number
                                       (how-many "\n" last-position start))
                        last-position start)
                  (push (selinux-mode-entry-create
                         :name name
                         :kind "type"
                         :file file
                         :line line-number
                         :column column
                         :definition definition
                         :required (in-require-p start))
                        entries))))
            (goto-char (point-min))
            (let ((regexp
                   (concat "^[ \t]*(typebounds[ \t]+"
                           "\\([A-Za-z_][A-Za-z0-9_]*\\)[ \t]+"
                           "\\([A-Za-z_][A-Za-z0-9_]*\\)")))
              (while (re-search-forward regexp nil t)
                (let* ((start (match-beginning 0))
                       (definition
                        (string-trim
                         (buffer-substring-no-properties
                          (line-beginning-position) (line-end-position))))
                       (column (save-excursion
                                 (goto-char start)
                                 (current-column))))
                  (dolist (name (list (match-string-no-properties 1)
                                      (match-string-no-properties 2)))
                    (push (selinux-mode-entry-create
                           :name name
                           :kind "type"
                           :file file
                           :line (line-number-at-pos start)
                           :column column
                           :definition definition
                           :required (in-require-p start))
                          entries))))))
        (let ((regexp
               "^[ \t]*\\_<\\(type\\|typealias\\|typebounds\\)\\_>[ \t]+\\([^;#\n]*\\)"))
          (while (re-search-forward regexp nil t)
            (let* ((start (match-beginning 0))
                   (names-part (match-string-no-properties 2))
                   (definition
                    (string-trim
                     (buffer-substring-no-properties
                      (line-beginning-position) (line-end-position))))
                   (column (save-excursion
                             (goto-char start)
                             (current-column)))
                   (names nil)
                   (position 0))
              (setq line-number (+ line-number
                                   (how-many "\n" last-position start))
                    last-position start)
              (while (string-match
                      "\\_<\\([A-Za-z_][A-Za-z0-9_]*\\)\\_>"
                      names-part position)
                (let ((name (match-string 1 names-part)))
                  (unless (member name '("alias" "type" "typealias"
                                         "typebounds"))
                    (push name names)))
                (setq position (match-end 0)))
              (dolist (name (delete-dups (nreverse names)))
                (push (selinux-mode-entry-create
                       :name name
                       :kind "type"
                       :file file
                       :line line-number
                       :column column
                       :definition definition
                       :required (in-require-p start))
                      entries))))))
      (nreverse entries)))))

(defun selinux-mode--boolean-entries-in-buffer (file cil)
  "Return boolean/tunable declaration entries in current buffer for FILE.
When CIL is non-nil, parse CIL `(boolean NAME ...)' and
`(tunable NAME ...)' forms; otherwise parse `gen_bool', `gen_tunable',
`bool', and `tunable' declarations with documentation comments above them."
  (save-excursion
    (goto-char (point-min))
    (let ((require-ranges (copy-sequence (selinux-mode--require-block-ranges)))
          entries)
      (cl-flet ((in-require-p (position)
                  (while (and require-ranges
                              (<= (cdar require-ranges) position))
                    (setq require-ranges (cdr require-ranges)))
                  (and require-ranges
                       (>= position (caar require-ranges))
                       (< position (cdar require-ranges)))))
        (if cil
            (let ((regexp
                   (concat "^[ \t]*(\\(boolean\\|tunable\\)[ \t]+"
                           "\\([A-Za-z_][A-Za-z0-9_]*\\)")))
              (while (re-search-forward regexp nil t)
                (let* ((start (match-beginning 0))
                       (name (match-string-no-properties 2))
                       (definition
                        (string-trim
                         (buffer-substring-no-properties
                          (line-beginning-position) (line-end-position)))))
                  (push (selinux-mode-entry-create
                         :name name
                         :kind "boolean"
                         :file file
                         :line (line-number-at-pos start)
                         :column (save-excursion
                                   (goto-char start)
                                   (current-column))
                         :definition definition)
                        entries))))
          (let ((regexp
                 (concat "^[ \t]*\\(?:"
                         "\\(gen_bool\\|gen_tunable\\)[ \t]*([ \t]*[`']?"
                         "\\|"
                         "\\(bool\\|tunable\\)[ \t]+[`']?"
                         "\\)"
                         "\\([A-Za-z_][A-Za-z0-9_]*\\)")))
            (while (re-search-forward regexp nil t)
              (let* ((start (match-beginning 0))
                     (name-position (match-beginning 3))
                     (name (match-string-no-properties 3)))
                (unless (in-require-p start)
                  (let ((definition
                         (string-trim
                          (buffer-substring-no-properties
                           (line-beginning-position) (line-end-position)))))
                    (push (selinux-mode-entry-create
                           :name name
                           :kind "boolean"
                           :file file
                           :line (line-number-at-pos start)
                           :column (save-excursion
                                     (goto-char name-position)
                                     (current-column))
                           :definition definition
                           :documentation
                           (selinux-mode--documentation-above start))
                          entries))))))))
      (nreverse entries))))

(defun selinux-mode--policycap-sid-classpermission-entries-in-buffer
    (file cil)
  "Return policycap, sid, and CIL classpermission entries for FILE."
  (save-excursion
    (goto-char (point-min))
    (let ((require-ranges (copy-sequence (selinux-mode--require-block-ranges)))
          entries)
      (cl-labels ((in-require-p (position)
                    (while (and require-ranges
                                (<= (cdar require-ranges) position))
                      (setq require-ranges (cdr require-ranges)))
                    (and require-ranges
                         (>= position (caar require-ranges))
                         (< position (cdar require-ranges))))
                  (collect (regexp kind)
                    (goto-char (point-min))
                    (while (re-search-forward regexp nil t)
                      (let* ((start (match-beginning 0))
                             (name-position (match-beginning 1))
                             (name (match-string-no-properties 1))
                             (definition
                              (string-trim
                               (buffer-substring-no-properties
                                (line-beginning-position)
                                (line-end-position)))))
                        (push (selinux-mode-entry-create
                               :name name
                               :kind kind
                               :file file
                               :line (line-number-at-pos start)
                               :column (save-excursion
                                         (goto-char name-position)
                                         (current-column))
                               :definition definition
                               :required (in-require-p start)
                               :documentation
                               (selinux-mode--documentation-above start))
                              entries)))))
        (if cil
            (progn
              (collect
               (concat "^[ \t]*(policycap[ \t]+"
                       "\\([A-Za-z_][A-Za-z0-9_]*\\)\\_>")
               "policycap")
              (collect
               (concat "^[ \t]*(sid[ \t]+"
                       "\\([A-Za-z_][A-Za-z0-9_]*\\)\\_>")
               "sid")
              (collect
               (concat "^[ \t]*(classpermission\\(?:set\\)?[ \t]+"
                       "\\([A-Za-z_][A-Za-z0-9_]*\\)\\_>")
               "perms"))
          (collect
           (concat "^[ \t]*policycap[ \t]+"
                   "\\([A-Za-z_][A-Za-z0-9_]*\\)\\_>")
           "policycap")
          (collect
           (concat "^[ \t]*sid[ \t]+"
                   "\\([A-Za-z_][A-Za-z0-9_]*\\)\\_>")
           "sid")))
      (nreverse entries))))

(defun selinux-mode--declaration-entries-in-buffer (file cil)
  "Return declaration entries in current buffer for FILE.
Parses types, booleans, attributes, roles, users, policycaps, and SIDs."
  (append (selinux-mode--type-entries-in-buffer file cil)
          (selinux-mode--boolean-entries-in-buffer file cil)
          (selinux-mode--attribute-role-user-entries-in-buffer file cil)
          (selinux-mode--policycap-sid-classpermission-entries-in-buffer
           file cil)))

(defun selinux-mode--attribute-role-user-entries-in-buffer (file cil)
  "Return attribute, role, and user declaration entries for FILE."
  (save-excursion
    (goto-char (point-min))
    (let ((require-ranges (copy-sequence (selinux-mode--require-block-ranges)))
          entries)
      (cl-labels ((in-require-p (position)
                  (while (and require-ranges
                              (<= (cdar require-ranges) position))
                    (setq require-ranges (cdr require-ranges)))
                  (and require-ranges
                       (>= position (caar require-ranges))
                       (< position (cdar require-ranges))))
                (add-entry (name kind start name-position definition)
                  (push (selinux-mode-entry-create
                         :name name
                         :kind kind
                         :file file
                         :line (line-number-at-pos start)
                         :column (save-excursion
                                   (goto-char name-position)
                                   (current-column))
                         :definition definition
                         :required (in-require-p start)
                         :documentation
                         (selinux-mode--documentation-above start))
                        entries)))
        (if cil
            (let ((regexp
                   (concat "^[ \t]*(\\(attribute\\|role\\|user\\)"
                           "[ \t]+\\([A-Za-z_][A-Za-z0-9_]*\\)")))
              (while (re-search-forward regexp nil t)
                (let* ((start (match-beginning 0))
                       (kind (match-string-no-properties 1))
                       (name (match-string-no-properties 2))
                       (definition
                        (string-trim
                         (buffer-substring-no-properties
                          (line-beginning-position)
                          (line-end-position)))))
                  (add-entry name kind start (match-beginning 2)
                             definition))))
          ;; `attribute name [name ...];'
          (goto-char (point-min))
          (let ((regexp "^[ \t]*attribute[ \t]+\\([^;#\n]*\\)"))
            (while (re-search-forward regexp nil t)
              (let* ((start (match-beginning 0))
                     (names-part (match-string-no-properties 1))
                     (names-start (match-beginning 1))
                     (definition
                      (string-trim
                       (buffer-substring-no-properties
                        (line-beginning-position)
                        (line-end-position))))
                     (position 0))
                (while (string-match
                        "\\_<\\([A-Za-z_][A-Za-z0-9_]*\\)\\_>"
                        names-part position)
                  (let ((name (match-string 1 names-part))
                        (name-position
                         (+ names-start (match-beginning 1)))
                        (next (match-end 0)))
                    (add-entry name "attribute" start name-position
                               definition)
                    (setq position next))))))
          ;; `role name ...;' and `attribute_role name;'
          (goto-char (point-min))
          (let ((regexp
                 (concat "^[ \t]*\\(?:role\\|attribute_role\\)[ \t]+"
                         "\\([A-Za-z_][A-Za-z0-9_]*\\)")))
            (while (re-search-forward regexp nil t)
              (add-entry (match-string-no-properties 1) "role"
                         (match-beginning 0) (match-beginning 1)
                         (string-trim
                          (buffer-substring-no-properties
                           (line-beginning-position)
                           (line-end-position))))))
          ;; `user name ...;' and `gen_user(name, ...)'
          (goto-char (point-min))
          (let ((regexp
                 (concat "^[ \t]*\\(?:user[ \t]+\\|gen_user[ \t]*(\\)"
                         "\\([A-Za-z_][A-Za-z0-9_]*\\)")))
            (while (re-search-forward regexp nil t)
              (add-entry (match-string-no-properties 1) "user"
                         (match-beginning 0) (match-beginning 1)
                         (string-trim
                          (buffer-substring-no-properties
                           (line-beginning-position)
                           (line-end-position))))))))
      (nreverse entries))))

(defun selinux-mode--strip-comment-prefix (line prefix)
  "Strip comment PREFIX from LINE."
  (replace-regexp-in-string
   (if (equal prefix "##")
       "\\`[ \t]*##[ \t]?"
     "\\`[ \t]*#[ \t]?")
     "" line))

(defun selinux-mode--interface-comment-lines (position)
  "Return raw documentation comment lines immediately above POSITION."
  (save-excursion
    (goto-char position)
    (beginning-of-line)
    (let (lines found)
      ;; Skip blank lines and separator-only lines (`#', `####', ...).
      (while (and (not found)
                  (zerop (forward-line -1)))
        (let ((line (buffer-substring-no-properties
                     (line-beginning-position) (line-end-position))))
          (unless (string-match-p "\\`[ \t]*\\(?:#+[ \t]*\\)?\\'" line)
            (setq found t))))
      (when found
        (let* ((line (buffer-substring-no-properties
                      (line-beginning-position) (line-end-position)))
               (separator (string-match-p "\\`[ \t]*#+[ \t]*\\'" line))
               (double (and (not separator)
                            (string-match-p "\\`[ \t]*##" line)))
               (single (and (not separator)
                            (not double)
                            (string-match-p "\\`[ \t]*#[ \t]" line))))
          (when (or double single)
            (let ((prefix (if double "##" "#"))
                  (continue t)
                  (first t))
              (while (and continue
                          (or first
                              (zerop (forward-line -1))))
                (setq first nil)
                (let ((current (buffer-substring-no-properties
                                (line-beginning-position)
                                (line-end-position))))
                  (if (and (not (string-match-p
                                 "\\`[ \t]*#+[ \t]*\\'" current))
                           (if double
                               (string-match-p "\\`[ \t]*##" current)
                             (string-match-p "\\`[ \t]*#[ \t]" current)))
                      (push (selinux-mode--strip-comment-prefix
                             current prefix)
                            lines)
                    (setq continue nil))))))))
      lines)))

(defun selinux-mode--format-doc-comments (lines)
  "Convert refpolicy documentation comment LINES to plain text."
  (when lines
    (let* ((raw (mapconcat #'identity lines "\n"))
           (param-regex
            (concat "<param[ \t\n]+name=\"\\([^\"]+\\)\"[^>]*>"
                    "\\(\\(?:.\\|\n\\)*?\\)</param>"))
           (params nil)
           (position 0))
      (while (string-match param-regex raw position)
        (let* ((name (match-string 1 raw))
               (body (match-string 2 raw))
               (end (match-end 0)))
          (push (selinux-mode--format-doc-param name body) params)
          (setq position end)))
      (setq raw (replace-regexp-in-string param-regex "" raw))
      (setq raw (replace-regexp-in-string "<rolecap[ \t]*/>" " " raw))
      (setq raw (replace-regexp-in-string "<rolebase[ \t]*/>" " " raw))
      (setq raw (replace-regexp-in-string "<infoflow[^>]*>" " " raw))
      (setq raw (replace-regexp-in-string "<li>" "\n- " raw))
      (setq raw (replace-regexp-in-string "</li>" "" raw))
      (dolist (tag '("p" "summary" "desc" "ul" "ol" "required"))
        (setq raw (replace-regexp-in-string
                   (format "</?%s[^>]*>" (regexp-quote tag))
                   "\n\n" raw)))
      (setq raw (replace-regexp-in-string "<[^>\n]+>" " " raw))
      (let ((blocks
             (delq nil
                   (mapcar
                    (lambda (chunk)
                      (let ((raw-lines
                             (delq nil
                                   (mapcar
                                    (lambda (raw-line)
                                      (let ((line (string-trim
                                                   (replace-regexp-in-string
                                                    "[ \t]+" " " raw-line))))
                                        (unless (string-empty-p line)
                                          line)))
                                    (split-string chunk "\n" t)))))
                        (when raw-lines
                          (if (and (> (length raw-lines) 1)
                                   (not (string-match-p "\\`- "
                                                        (car raw-lines)))
                                   (cl-every
                                    (lambda (line)
                                      (string-match-p "[;)]\\'" line))
                                    raw-lines))
                              (mapconcat #'identity raw-lines "\n")
                            (let (formatted)
                              (dolist (line raw-lines)
                                (if (or (null formatted)
                                        (string-match-p "\\`- " line))
                                    (setq formatted
                                          (append formatted (list line)))
                                  (setq formatted
                                        (append (butlast formatted)
                                                (list
                                                 (concat (car (last formatted))
                                                         " "
                                                         line))))))
                              (let ((block (mapconcat #'identity
                                                      formatted "\n")))
                                (if (string-match-p "\\`- " block)
                                    block
                                  (selinux-mode--fill-doc-block block))))))))
                    (split-string raw "\n\\{2,\\}" t)))))
        ;; Remove a paragraph that merely repeats the preceding paragraph
        ;; (common where <desc> repeats the first line of <summary>).
        (let ((deduped nil))
          (dolist (block blocks)
            (let ((prev (car (last deduped))))
              (cond
               ((and prev (string= prev block))
                nil)
               ((and prev (string-prefix-p prev block))
                (let ((rest (string-trim-left
                             (substring block (length prev))
                             "[.,:; \t\n]+")))
                  (unless (string-empty-p rest)
                    (unless (string-match-p "\\`- " rest)
                      (setq rest (selinux-mode--fill-doc-block rest)))
                    (setq deduped (append deduped (list rest))))))
               (t
                (setq deduped (append deduped (list block)))))))
          (setq blocks deduped))
        (setq params (nreverse params))
        (let ((parts (append blocks
                             (when params
                               (list (mapconcat #'identity params "\n")))))
              (result nil))
          (dolist (part parts)
            (unless (string-empty-p part)
              (push part result)))
          (setq result (string-trim (mapconcat #'identity
                                               (nreverse result)
                                               "\n\n")))
          (unless (string-empty-p result)
            (selinux-mode--wrap-doc-lines result)))))))

(defun selinux-mode--hard-wrap-lines (text)
  "Break any line in TEXT longer than 78 characters."
  (mapconcat
   (lambda (line)
     (if (<= (length line) 78)
         line
       (let (chunks)
         (while (> (length line) 78)
           (push (substring line 0 78) chunks)
           (setq line (substring line 78)))
         (push line chunks)
         (mapconcat #'identity (nreverse chunks) "\n"))))
   (split-string text "\n")
   "\n"))

(defun selinux-mode--fill-doc-block (text)
  "Wrap documentation paragraph TEXT to a narrow fill column."
  (with-temp-buffer
    (insert text)
    (let ((fill-column 78))
      (fill-region (point-min) (point-max)))
    (string-trim (selinux-mode--hard-wrap-lines (buffer-string)))))

(defun selinux-mode--wrap-doc-lines (text)
  "Wrap lines in TEXT longer than 78 columns.
Existing line breaks are preserved; only overlong lines are wrapped."
  (mapconcat
   (lambda (line)
     (if (<= (length line) 78)
         line
       (with-temp-buffer
         (insert line)
         (let ((fill-column 78))
           (fill-region (point-min) (point-max)))
         (selinux-mode--hard-wrap-lines
          (string-trim-right (buffer-string))))))
   (split-string text "\n")
   "\n"))

(defun selinux-mode--format-doc-param (name body)
  "Format documentation param NAME with BODY."
  (let ((summaries nil)
        (position 0))
    (while (string-match
            "<summary>\\(\\(?:.\\|\n\\)*?\\)</summary>" body position)
      (let* ((inner (match-string 1 body))
             (end (match-end 0))
             (summary (string-trim
                       (replace-regexp-in-string
                        "[ \t\n]+" " " inner))))
        (unless (string-empty-p summary)
          (push summary summaries))
        (setq position end)))
    (if summaries
        (format "%s: %s" name
                (mapconcat #'identity (nreverse summaries) " "))
      name)))

(defun selinux-mode--documentation-above (position)
  "Return formatted documentation comments above POSITION, or nil."
  (selinux-mode--format-doc-comments
   (selinux-mode--interface-comment-lines position)))

(defun selinux-mode--parse-file (file)
  "Parse FILE and return a list of interface, macro, and type entries."
  (let* ((support-macro (string-suffix-p ".spt" file))
         (basename (file-name-nondirectory file))
         (start-regexp (if support-macro
                           selinux-mode--macro-start-regexp
                         selinux-mode--interface-start-regexp)))
    (with-temp-buffer
      (insert-file-contents file)
      (goto-char (point-min))
      (let ((line-number 1)
            (last-position (point-min))
            entries)
        (while (re-search-forward start-regexp nil t)
          (let* ((name (match-string-no-properties 1))
                 (kind (cond
                        ((not support-macro) "interface")
                        ((string-suffix-p "_class_set" name) "class-set")
                        ((member basename
                                 '("obj_perm_sets.spt" "all_perms.spt"))
                         "perms")
                        (t "macro")))
                 (start (match-beginning 0))
                 (column (save-excursion
                           (goto-char start)
                           (current-column)))
                 (end-on-line
                  (save-excursion
                    (goto-char (match-end 0))
                    (and (re-search-forward "')" (line-end-position) t)
                         (point)))))
            (if end-on-line
                (goto-char end-on-line)
              (forward-line 1)
              (while (and (not (eobp))
                          (not (looking-at
                                selinux-mode--interface-end-regexp)))
                (forward-line 1))
              (when (looking-at selinux-mode--interface-end-regexp)
                (forward-line 1)))
            (push (selinux-mode-entry-create
                   :name name
                   :kind kind
                   :file file
                   :line (progn
                           (setq line-number
                                 (+ line-number
                                    (how-many "\n" last-position start))
                                 last-position start)
                           line-number)
                   :column column
                   :definition (buffer-substring-no-properties start (point))
                   :documentation (selinux-mode--documentation-above start))
                  entries)))
        (append (nreverse entries)
                (selinux-mode--type-entries-in-buffer file nil))))))

(defun selinux-mode--build-index (directories)
  "Build and return an interface hash table for DIRECTORIES."
  (let ((table (make-hash-table :test #'equal)))
    (dolist (file (selinux-mode--interface-files directories))
      (dolist (entry (selinux-mode--parse-file file))
        (puthash (selinux-mode-entry-name entry)
                 (append (gethash (selinux-mode-entry-name entry) table)
                         (list entry))
                 table)))
    table))

(defun selinux-mode--index-cache-payload (directories table)
  "Create serializable cache payload for TABLE built from DIRECTORIES."
  (let (entries)
    (maphash
     (lambda (name entry-list)
       (dolist (entry entry-list)
         (push (list name
                     (selinux-mode-entry-kind entry)
                     (selinux-mode-entry-file entry)
                     (selinux-mode-entry-line entry)
                     (selinux-mode-entry-column entry)
                     (selinux-mode-entry-definition entry)
                     (selinux-mode--entry-required-p entry)
                     (selinux-mode--entry-documentation entry))
               entries)))
     table)
    (list :version 9
          :directories directories
          :files (selinux-mode--directory-fingerprint directories)
          :entries (nreverse entries))))

(defun selinux-mode--write-index-cache (directories table)
  "Write the index cache for DIRECTORIES and TABLE to disk."
  (let ((file (selinux-mode--cache-file "index-cache.json"))
        (payload (selinux-mode--index-cache-payload directories table)))
    (when (selinux-mode--cache-json-available-p)
      (selinux-mode--write-cache-json-file
       file
       (selinux-mode--cache-json-encode-index payload)))))

(defun selinux-mode--read-index-cache (directories)
  "Read and return cached index for DIRECTORIES if it is still valid."
  (let ((file (selinux-mode--cache-file "index-cache.json")))
    (when (file-readable-p file)
      (condition-case nil
          (let* ((object (selinux-mode--read-cache-json-file file))
                 (payload (and object
                               (selinux-mode--cache-json-decode-index
                                object))))
            (when (and (selinux-mode--cache-index-payload-p
                        payload directories)
                       (equal (plist-get payload :files)
                              (selinux-mode--directory-fingerprint
                               directories)))
              (let ((table (make-hash-table :test #'equal)))
                (dolist (entry (plist-get payload :entries))
                  (let ((struct (selinux-mode-entry-create
                                 :name (nth 0 entry)
                                 :kind (nth 1 entry)
                                 :file (nth 2 entry)
                                 :line (nth 3 entry)
                                 :column (nth 4 entry)
                                 :definition (nth 5 entry)
                                 :required (nth 6 entry)
                                 :documentation (nth 7 entry))))
                    (puthash (selinux-mode-entry-name struct)
                             (append (gethash (selinux-mode-entry-name struct)
                                              table)
                                     (list struct))
                             table)))
                table)))
        (error nil)))))

(defun selinux-mode--load-index-sync (directories)
  "Synchronously build and cache the index for DIRECTORIES."
  (let ((table (selinux-mode--build-index directories)))
    (setq selinux-mode--index-cache (cons directories table))
    (selinux-mode--write-index-cache directories table)
    table))

(defun selinux-mode--index-build-step ()
  "Parse a small batch of policy headers for the background index build."
  (when selinux-mode--index-build-state
    (let* ((state selinux-mode--index-build-state)
           (directories (plist-get state :directories))
           (files (plist-get state :files))
           (table (plist-get state :table))
           (start (float-time)))
      (while (and files (< (- (float-time) start) 0.015))
        (let ((file (pop files)))
          (dolist (entry (selinux-mode--parse-file file))
            (puthash (selinux-mode-entry-name entry)
                     (append (gethash (selinux-mode-entry-name entry) table)
                             (list entry))
                     table))))
      (if files
          (progn
            (setq selinux-mode--index-build-state
                  (plist-put state :files files))
            (setq selinux-mode--index-build-timer
                  (run-with-idle-timer 0.01 nil
                                       #'selinux-mode--index-build-step)))
        (setq selinux-mode--index-cache (cons directories table)
              selinux-mode--index-build-state nil
              selinux-mode--index-build-timer nil
              selinux-mode--index-loading nil)
        (selinux-mode--write-index-cache directories table)
        (message "selinux-mode: indexed %d definitions; %s"
                 (hash-table-count table)
                 (selinux-mode--configured-sources-summary))
        (selinux-mode--refontify-policy-buffers)))))

(defun selinux-mode--start-index-build (directories)
  "Start an incremental background index build for DIRECTORIES."
  (when (and selinux-mode--index-build-state
             (not (equal (plist-get selinux-mode--index-build-state :directories)
                         directories)))
    (selinux-mode--cancel-index-build))
  (unless selinux-mode--index-build-state
    (setq selinux-mode--index-loading t)
    (message "selinux-mode: building policy definition index...")
    (let ((files (selinux-mode--interface-files directories)))
      (if (null files)
          (progn
            (setq selinux-mode--index-loading nil
                  selinux-mode--index-cache
                  (cons directories (make-hash-table :test #'equal)))
            (selinux-mode--write-index-cache
             directories (cdr selinux-mode--index-cache)))
        (setq selinux-mode--index-build-state
              (list :directories directories
                    :files files
                    :table (make-hash-table :test #'equal)))
        (setq selinux-mode--index-build-timer
              (run-with-idle-timer 0.01 nil
                                   #'selinux-mode--index-build-step))))))

(defun selinux-mode--index ()
  "Return the cached definition index, loading or scheduling it if needed."
  (let ((directories (selinux-mode--include-directories)))
    (cond
     ((and selinux-mode--index-cache
           (equal (car selinux-mode--index-cache) directories))
      (cdr selinux-mode--index-cache))
     ((and selinux-mode--index-build-state
           (equal (plist-get selinux-mode--index-build-state :directories)
                  directories))
      selinux-mode--empty-index)
     (t
      (setq selinux-mode--index-cache nil)
      (when (and selinux-mode--index-build-state
                 (not (equal
                       (plist-get selinux-mode--index-build-state :directories)
                       directories)))
        (selinux-mode--cancel-index-build))
      (let ((cached (selinux-mode--read-index-cache directories)))
        (if cached
            (progn
              (setq selinux-mode--index-cache (cons directories cached)
                    selinux-mode--index-loading nil)
              (cdr selinux-mode--index-cache))
          (cond
           (noninteractive
            (selinux-mode--load-index-sync directories))
           (selinux-mode-async-load
            (selinux-mode--start-index-build directories)
            selinux-mode--empty-index)
           (t
            (selinux-mode--load-index-sync directories)))))))))

(defun selinux-mode--reset-policy-caches ()
  "Cancel background cache work and clear parsed policy caches."
  (selinux-mode--cancel-index-build)
  (selinux-mode--cancel-refpolicy-warm)
  (selinux-mode--cancel-refpolicy-validation)
  (when (timerp selinux-mode--refpolicy-check-timer)
    (cancel-timer selinux-mode--refpolicy-check-timer))
  (when (timerp selinux-mode--completion-warm-timer)
    (cancel-timer selinux-mode--completion-warm-timer))
  (setq selinux-mode--refpolicy-check-timer nil
        selinux-mode--completion-warm-timer nil
        selinux-mode--completion-candidate-cache nil)
  (ignore-errors
    (delete-file (selinux-mode--refpolicy-declarations-cache-file)))
  (setq selinux-mode--index-cache nil
        selinux-mode--policy-info-cache :unset
        selinux-mode--policy-info-source nil
        selinux-mode--policy-info-settings-used nil
        selinux-mode--auto-include-directories-cache :unset
        selinux-mode--local-types-cache nil
        selinux-mode--refpolicy-types-cache nil
        selinux-mode--fc-regex-cache nil
        selinux-mode--shared-fc-regex-cache nil
        selinux-mode--permission-set-expansion-cache nil
        selinux-mode--permission-set-class-cache nil
        selinux-mode--policy-kind-cache nil
        selinux-mode--boolean-defaults-cache nil
        selinux-mode--modules-info-cache nil))

(defun selinux-mode--post-source-change ()
  "Load policy data and schedule background work after source changes."
  (selinux-mode--policy-info)
  (selinux-mode--warm-refpolicy-declarations-async)
  (selinux-mode--schedule-refpolicy-refresh)
  (selinux-mode--warm-completion-candidates-async)
  (selinux-mode--refontify-policy-buffers))

;;;###autoload
(defun selinux-mode-refresh-cache ()
  "Rebuild the SELinux definition index and policy symbol data."
  (interactive)
  (selinux-mode--reset-policy-caches)
  (let* ((directories (selinux-mode--include-directories))
         (table (selinux-mode--load-index-sync directories)))
    (when (called-interactively-p 'interactive)
      (message "selinux-mode: indexed %d definitions; %s"
               (hash-table-count table)
               (selinux-mode--configured-sources-summary))))
  (selinux-mode--post-source-change))

(defun selinux-mode-interface-names ()
  "Return the sorted list of known interface names."
  (sort (hash-table-keys (selinux-mode--index)) #'string<))

(defun selinux-mode-interface-entries (name)
  "Return all definition entries named NAME."
  (gethash name (selinux-mode--index)))

(defun selinux-mode-interface-entry (name)
  "Return the first definition entry named NAME."
  (car (selinux-mode-interface-entries name)))

(defun selinux-mode-interface-definition (name)
  "Return the full definition text for NAME, or nil."
  (when-let* ((entry (selinux-mode-interface-entry name)))
    (selinux-mode-entry-definition entry)))

(defun selinux-mode--xref-identifier-at-point ()
  "Return the SELinux identifier at point, or nil."
  (save-excursion
    (let* ((position (point))
           (start (progn (skip-chars-backward "A-Za-z0-9_") (point)))
           (end (save-excursion
                  (goto-char position)
                  (skip-chars-forward "A-Za-z0-9_")
                  (point))))
      (let ((identifier (buffer-substring-no-properties start end)))
        (when (and (> (length identifier) 0)
                   (string-match-p "\\`[A-Za-z_][A-Za-z0-9_]*\\'" identifier))
          (let ((syntax (syntax-ppss start)))
            (unless (or (nth 3 syntax) (nth 4 syntax))
              identifier)))))))

(defun selinux-mode--xref-backend ()
  "Return the SELinux xref backend."
  'selinux-mode-xref)

(defconst selinux-mode--xref-declaration-keywords
  '("type" "typealias" "typebounds" "typeattribute" "attribute"
    "attribute_role"
    "role" "roleattribute" "user" "userattribute" "bool" "tunable"
    "gen_bool" "gen_tunable" "class" "common" "sid" "policycap"
    "sens" "cat")
  "Policy keywords that declare named SELinux symbols.")

(defconst selinux-mode--xref-cil-declaration-keywords
  '("type" "typealias" "typebounds" "typeattribute" "typeattributeset"
    "role" "roleattribute" "roleattributeset"
    "user" "userattribute" "userrange"
    "boolean" "tunable" "class" "common" "classcommon"
    "classpermission" "classpermissionset"
    "sid" "policycap" "sens" "cat")
  "CIL keywords that declare named SELinux symbols.")

(defun selinux-mode--xref-keywords-for-kind (kind cil)
  "Return declaration keywords for KIND, or nil for unrestricted search.
When CIL is non-nil, use CIL declaration keywords."
  (when kind
    (if (consp kind)
        (delete-dups
         (apply #'append
                (mapcar (lambda (k)
                          (selinux-mode--xref-keywords-for-kind k cil))
                        kind)))
      (if cil
        (pcase kind
          ("type" '("type" "typealias" "typebounds"))
          ("attribute" '("typeattribute"))
          ("role" '("role" "roleattribute"))
          ("user" '("user" "userattribute"))
          ("boolean" '("boolean" "tunable"))
          ("class" '("class"))
          ("sid" '("sid"))
          ("policycap" '("policycap"))
          (_ nil))
        (pcase kind
          ("type" '("type" "typealias" "typebounds"))
          ("attribute" '("attribute" "attribute_role"))
          ("role" '("role" "roleattribute"))
          ("user" '("user" "userattribute"))
          ("boolean" '("bool" "gen_bool" "tunable" "gen_tunable"))
          ("class" '("class"))
          ("sid" '("sid"))
          ("policycap" '("policycap"))
          (_ nil))))))

(defun selinux-mode--xref-policy-files ()
  "Return policy files to search for the current buffer.
Uses the current project's files when available, and always includes
policy files in the current buffer's directory."
  (let* ((file (buffer-file-name))
         (directory (if file (file-name-directory file) default-directory))
         (project (and (fboundp 'project-current)
                       (ignore-errors (project-current nil directory))))
         (root (and project (ignore-errors (project-root project))))
         (project-files
          (when root
            (condition-case nil
                (mapcar (lambda (name) (expand-file-name name root))
                        (project-files project))
              (error nil))))
         (local-files
          (directory-files
           directory t
           "\\.\\(?:te\\|if\\|fc\\|spt\\|cil\\)\\'\\|\\(?:security_classes\\|access_vectors\\|global_booleans\\|global_tunables\\)\\'")))
    (delete-dups
     (cl-remove-if-not
      (lambda (name)
        (and (selinux-mode--policy-file-name-p name)
             (file-regular-p name)))
      (append project-files local-files)))))

(defun selinux-mode--xref-line-text ()
  "Return the current line trimmed with whitespace runs collapsed."
  (replace-regexp-in-string
   "[ \t]+" " "
   (string-trim
    (buffer-substring-no-properties
     (line-beginning-position) (line-end-position)))))

(defun selinux-mode--xref-search-fc-buffer (identifier file)
  "Search current buffer for IDENTIFIER in `.fc' file FILE."
  (let ((id-regexp (concat "\\_<" (regexp-quote identifier) "\\_>"))
        results
        last-line)
    (goto-char (point-min))
    (while (re-search-forward id-regexp nil t)
      (let* ((position (match-beginning 0))
             (line (line-number-at-pos position)))
        (unless (or (eq line last-line)
                    (save-excursion
                      (goto-char position)
                      (beginning-of-line)
                      (looking-at-p "[ \t]*[#;]")))
          (let* ((column (save-excursion
                           (goto-char position)
                           (current-column)))
                 (text (save-excursion
                         (goto-char position)
                         (selinux-mode--xref-line-text))))
            (push (xref-make
                   (format "file context: %s" text)
                   (xref-make-file-location file line column))
                  results)
            (setq last-line line)))))
    (nreverse results)))

(defun selinux-mode--xref-search-fc-file (identifier file)
  "Return xref items for IDENTIFIER in file context FILE."
  (let ((buffer (find-buffer-visiting file)))
    (if (and buffer (buffer-live-p buffer) (buffer-modified-p buffer))
        (with-current-buffer buffer
          (selinux-mode--xref-search-fc-buffer identifier file))
      (when (file-readable-p file)
        (with-temp-buffer
          (insert-file-contents file)
          (selinux-mode--xref-search-fc-buffer identifier file))))))

(defun selinux-mode--require-block-ranges ()
  "Return (START . END) ranges of require blocks in the current buffer."
  (save-excursion
    (let (ranges)
      ;; m4/refpolicy gen_require(` ... ') blocks.
      (goto-char (point-min))
      (while (re-search-forward "\\_<gen_require\\_>[ \t\n]*(" nil t)
        (let ((start (match-beginning 0)))
          (unless (save-excursion
                    (goto-char start)
                    (beginning-of-line)
                    (looking-at-p "[ \t]*[#;]"))
            (goto-char (match-end 0))
            (skip-chars-forward " \t\n`'")
            (let ((end (if (re-search-forward "')" nil t)
                           (match-end 0)
                         (point-max))))
              (push (cons start end) ranges)
              (goto-char end)))))
      ;; SELinux policy require { ... } blocks.
      (goto-char (point-min))
      (while (re-search-forward "\\_<require\\_>[ \t\n]*{" nil t)
        (let ((start (match-beginning 0))
              (depth 1)
              (position (match-end 0)))
          (while (and (> depth 0) (< position (point-max)))
            (goto-char position)
            (pcase (char-after)
              (?\{ (setq depth (1+ depth)))
              (?\} (setq depth (1- depth))))
            (setq position (1+ position)))
          (push (cons start position) ranges)))
      (sort ranges (lambda (a b) (< (car a) (car b)))))))

(defun selinux-mode--position-in-ranges-p (position ranges)
  "Return non-nil if POSITION is within one of RANGES."
  (cl-some (lambda (range)
             (and (>= position (car range))
                  (< position (cdr range))))
           ranges))

(defun selinux-mode--xref-collect-declarations
    (regexp file &optional require-ranges require-only)
  "Collect declaration xref items matching REGEXP in FILE.
REGEXP must have the declaration keyword in group 1 and the identifier
in group 2.  Matches inside REQUIRE-RANGES are ignored unless
REQUIRE-ONLY is non-nil, in which case only matches inside require
blocks are collected."
  (goto-char (point-min))
  (let (results)
    (while (re-search-forward regexp nil t)
      (let* ((position (match-beginning 2))
             (line (line-number-at-pos position))
             (column (save-excursion
                       (goto-char position)
                       (current-column)))
             (keyword (match-string-no-properties 1))
             (in-require
              (selinux-mode--position-in-ranges-p position require-ranges)))
        (when (if require-only in-require (not in-require))
          (push (xref-make
                 (format "policy %s (%s): %s"
                         (if require-only "require" "definition")
                         keyword
                         (selinux-mode--xref-line-text))
                 (xref-make-file-location file line column))
                results))))
    (nreverse results)))

(defun selinux-mode--xref-search-declaration-buffer
    (identifier file cil &optional require-only kind)
  "Search current buffer for a declaration of IDENTIFIER in FILE.
When CIL is non-nil, use CIL declaration syntax.  Only declaration names
are matched, not permissions listed in `class' or `common' bodies or
declarations inside require blocks.  When REQUIRE-ONLY is non-nil,
search only declarations inside require blocks.  When KIND is non-nil,
restrict declaration keywords to that symbol kind."
  (let ((id-regexp (concat "\\_<" (regexp-quote identifier) "\\_>"))
        (require-ranges (selinux-mode--require-block-ranges))
        (allowed (selinux-mode--xref-keywords-for-kind kind cil)))
    (if cil
        (let ((results
               (selinux-mode--xref-collect-declarations
                (concat "^[ \t]*(\\_<\\("
                        (regexp-opt
                         (or allowed
                             selinux-mode--xref-cil-declaration-keywords))
                        "\\)\\_>[ \t]+\\(" id-regexp "\\)")
                file require-ranges require-only)))
          (when (or (null allowed)
                    (member "typebounds" allowed))
            (setq results
                  (append
                   results
                   (selinux-mode--xref-collect-declarations
                    (concat "^[ \t]*(\\_<\\(typebounds\\)\\_>[ \t]+"
                            "[A-Za-z_][A-Za-z0-9_]*[ \t]+\\("
                            id-regexp "\\)")
                    file require-ranges require-only))))
          results)
      (let* ((keywords (or allowed selinux-mode--xref-declaration-keywords))
             (class-keywords
              (cl-intersection keywords '("class" "common") :test #'equal))
             (gen-keywords
              (cl-intersection keywords '("gen_bool" "gen_tunable")
                               :test #'equal))
             (other-keywords
              (cl-remove-if
               (lambda (keyword)
                 (member keyword
                         '("class" "common" "gen_bool" "gen_tunable")))
               keywords))
             results)
        (when class-keywords
          (setq results
                (append results
                        (selinux-mode--xref-collect-declarations
                         (concat "^[ \t]*\\_<\\("
                                 (regexp-opt class-keywords)
                                 "\\)\\_>[ \t]+\\(" id-regexp "\\)")
                         file require-ranges require-only))))
        (when other-keywords
          (setq results
                (append results
                        (selinux-mode--xref-collect-declarations
                         (concat "^[ \t]*\\_<\\("
                                 (regexp-opt other-keywords)
                                 "\\)\\_>[ \t]+[^;{#()\n]*\\("
                                 id-regexp "\\)")
                         file require-ranges require-only))))
        (when gen-keywords
          (setq results
                (append results
                        (selinux-mode--xref-collect-declarations
                         (concat "^[ \t]*\\_<\\("
                                 (regexp-opt gen-keywords)
                                 "\\)\\_>[ \t]*([ \t]*\\("
                                 id-regexp "\\)")
                         file require-ranges require-only))))
        results))))

(defun selinux-mode--xref-search-flask-buffer
    (identifier file kind require-only)
  "Search flask FILE for class/common declarations of IDENTIFIER.
KIND optionally restricts declaration keywords to that symbol kind."
  (let* ((basename (file-name-nondirectory file))
         (allowed (selinux-mode--xref-keywords-for-kind kind nil))
         (candidate-keywords
          (if (string= basename "security_classes")
              '("class")
            '("class" "common")))
         (keywords
          (if allowed
              (cl-intersection allowed candidate-keywords :test #'equal)
            candidate-keywords)))
    (when keywords
      (let ((id-regexp (concat "\\_<" (regexp-quote identifier) "\\_>")))
        (selinux-mode--xref-collect-declarations
         (concat "^[ \t]*\\_<\\("
                 (regexp-opt keywords)
                 "\\)\\_>[ \t]+\\(" id-regexp "\\)")
         file nil require-only)))))

(defun selinux-mode--xref-search-file
    (identifier file &optional require-only kind)
  "Search FILE for a `.fc' reference or declaration of IDENTIFIER.
Returns a list of (KIND . XREF) where KIND is `fc' or `declaration' or
`require'.  When REQUIRE-ONLY is non-nil, only require declarations are
returned for policy source files.  When KIND is non-nil, restrict
declaration keywords to that symbol kind."
  (let* ((extension (downcase (or (file-name-extension file) "")))
         (cil (string= extension "cil"))
         (fc (string= extension "fc"))
         (flask (selinux-mode--flask-policy-file-p file))
         (boolean-file (selinux-mode--boolean-policy-file-p file))
         (config-file (selinux-mode--refpolicy-config-file-p file)))
    (when (or (member extension '("te" "if" "fc" "spt" "cil"))
              flask boolean-file config-file)
      (let ((buffer (find-buffer-visiting file)))
        (if (and buffer (buffer-live-p buffer) (buffer-modified-p buffer))
            (with-current-buffer buffer
              (if fc
                  (mapcar (lambda (hit) (cons 'fc hit))
                          (selinux-mode--xref-search-fc-buffer identifier file))
                (if flask
                    (mapcar (lambda (hit) (cons 'declaration hit))
                            (selinux-mode--xref-search-flask-buffer
                             identifier file kind require-only))
                  (mapcar (lambda (hit) (cons 'declaration hit))
                          (selinux-mode--xref-search-declaration-buffer
                           identifier file cil require-only kind)))))
          (when (file-readable-p file)
            (with-temp-buffer
              (insert-file-contents file)
              (if fc
                  (mapcar (lambda (hit) (cons 'fc hit))
                          (selinux-mode--xref-search-fc-buffer identifier file))
                (if flask
                    (mapcar (lambda (hit) (cons 'declaration hit))
                            (selinux-mode--xref-search-flask-buffer
                             identifier file kind require-only))
                  (mapcar (lambda (hit) (cons 'declaration hit))
                          (selinux-mode--xref-search-declaration-buffer
                           identifier file cil require-only kind)))))))))))

(defun selinux-mode--xref-source-definitions (identifier &optional kind)
  "Return xref definitions for IDENTIFIER in policy sources.
File-context matches from `.fc' files are returned first, followed by
declarations in policy files.  Searches the current project/buffer,
then falls back to the configured refpolicy tree and installed file
contexts under `/etc/selinux'.  KIND optionally restricts declaration
keywords to those for that symbol kind."
  (let (fc-matches declaration-matches)
    (cl-flet ((search-file
               (file)
               (dolist (found (selinux-mode--xref-search-file
                               identifier file nil kind))
                 (if (eq (car found) 'fc)
                     (push (cdr found) fc-matches)
                   (push (cdr found) declaration-matches)))))
      (dolist (file (selinux-mode--xref-policy-files))
        (search-file file))
      (when (and (null fc-matches) (null declaration-matches))
        (let* ((installed-files (selinux-mode--installed-context-files))
               (fallback-files
                (delete-dups
                 (append (selinux-mode--refpolicy-policy-files)
                         installed-files))))
          (dolist (file fallback-files)
            (if (member file installed-files)
                (dolist (hit (selinux-mode--xref-search-fc-file identifier file))
                  (push hit fc-matches))
              (search-file file))))))
    (if (or fc-matches declaration-matches)
        (append (nreverse fc-matches) (nreverse declaration-matches))
      ;; No real declaration was found; fall back to declarations/references
      ;; inside gen_require/require blocks so M-. can still jump somewhere.
      (let (require-matches)
        (cl-flet ((search-requires
                   (file)
                   (dolist (found
                            (selinux-mode--xref-search-file
                             identifier file t kind))
                     (when (eq (car found) 'declaration)
                       (push (cdr found) require-matches)))))
          (let ((project-files (selinux-mode--xref-policy-files)))
            (dolist (file project-files)
              (search-requires file))
            (when (null require-matches)
              (dolist (file (selinux-mode--refpolicy-policy-files))
                (unless (member file project-files)
                  (search-requires file))))))
        (nreverse require-matches)))))

(defun selinux-mode--permission-p (identifier)
  "Return non-nil if IDENTIFIER is a known SELinux permission."
  (let ((info (selinux-mode--policy-info)))
    (and (gethash identifier (plist-get info :permissions)) t)))

(defun selinux-mode--xref-search-references-buffer (identifier file)
  "Return xref matches for IDENTIFIER references in the current buffer."
  (let ((regexp (concat "\\_<" (regexp-quote identifier) "\\_>"))
        results)
    (goto-char (point-min))
    (while (re-search-forward regexp nil t)
      (let ((position (match-beginning 0)))
        (unless (save-excursion
                  (goto-char position)
                  (beginning-of-line)
                  (looking-at-p "[ \t]*[#;]"))
          (let ((line (line-number-at-pos position))
                (column (save-excursion
                          (goto-char position)
                          (current-column)))
                (summary (save-excursion
                           (goto-char position)
                           (selinux-mode--xref-line-text))))
            (push (xref-make-match
                   summary
                   (xref-make-file-location file line column)
                   (length identifier))
                  results)))))
    (nreverse results)))

(cl-defmethod xref-backend-references ((_backend (eql selinux-mode-xref)) identifier)
  (let* ((identifier (selinux-mode--strip-kind-prefix identifier))
         (files
          (delete-dups
           (append
            (selinux-mode--xref-policy-files)
            (selinux-mode--refpolicy-policy-files)
            (selinux-mode--interface-files
             (selinux-mode--include-directories)))))
         results)
    (dolist (file files)
      (let ((buffer (and file (find-buffer-visiting file))))
        (cond
         ((and buffer (buffer-live-p buffer) (buffer-modified-p buffer))
          (with-current-buffer buffer
            (setq results
                  (nconc results
                         (selinux-mode--xref-search-references-buffer
                          identifier file)))))
         ((and file (file-readable-p file))
          (with-temp-buffer
            (insert-file-contents file)
            (setq results
                  (nconc results
                         (selinux-mode--xref-search-references-buffer
                          identifier file))))))))
    results))

(cl-defmethod xref-backend-apropos ((_backend (eql selinux-mode-xref)) pattern)
  (let (results)
    (dolist (name (delete-dups
                   (append (selinux-mode-interface-names)
                           (selinux-mode--local-type-names))))
      (when (string-match-p pattern name)
        (dolist (entry (selinux-mode-interface-entries name))
          (push (xref-make
                 (format "%s %s" (selinux-mode-entry-kind entry) name)
                 (xref-make-file-location
                  (selinux-mode-entry-file entry)
                  (selinux-mode-entry-line entry)
                  (selinux-mode-entry-column entry)))
                results))
        (dolist (entry (selinux-mode--local-type-entries name))
          (push (xref-make
                 (format "type %s" name)
                 (xref-make-file-location
                  (selinux-mode-entry-file entry)
                  (selinux-mode-entry-line entry)
                  (selinux-mode-entry-column entry)))
                results))))
    (nreverse results)))

(cl-defmethod xref-backend-identifier-at-point ((_backend (eql selinux-mode-xref)))
  (selinux-mode--xref-identifier-at-point))

(cl-defmethod xref-backend-definitions ((_backend (eql selinux-mode-xref)) identifier)
  (setq identifier (selinux-mode--strip-kind-prefix identifier))
  (cl-flet ((make-items
             (entries)
             (mapcar
              (lambda (entry)
                (xref-make
                 (format "%s %s" (selinux-mode-entry-kind entry) identifier)
                 (xref-make-file-location
                  (selinux-mode-entry-file entry)
                  (selinux-mode-entry-line entry)
                  (selinux-mode-entry-column entry))))
              entries)))
    (let* ((entries (selinux-mode-interface-entries identifier))
           (non-type-entries
            (cl-remove-if (lambda (entry)
                            (equal (selinux-mode-entry-kind entry) "type"))
                          entries)))
      (or (make-items non-type-entries)
          (let ((kinds (selinux-mode--policy-info-kinds identifier)))
            (unless (equal kinds '("permission"))
              (or (selinux-mode--xref-source-definitions
                   identifier
                   (cl-remove "permission" kinds :test #'equal))
                  ;; Last resort: a required type declaration from an
                  ;; include-file gen_require block.
                  (make-items
                   (cl-remove-if-not
                    (lambda (entry)
                      (equal (selinux-mode-entry-kind entry) "type"))
                    entries)))))))))

(cl-defmethod xref-backend-identifier-completion-table
  ((_backend (eql selinux-mode-xref)))
  (let ((names (selinux-mode--all-symbol-names)))
    (lambda (string predicate action)
      (if (eq action 'metadata)
          '(metadata
            (annotation-function . selinux-mode--xref-identifier-annotation)
            (category . selinux-mode-xref))
        (let ((parsed (selinux-mode--kind-prefix-parse string)))
          (if parsed
              (let* ((kind (car parsed))
                     (remainder (cadr parsed))
                     (prefix (substring string 0
                                        (- (length string)
                                           (length remainder))))
                     (filtered
                      (selinux-mode--xref-candidates-for-kind
                       names kind)))
                (completion-table-with-context
                 prefix filtered remainder predicate action))
            (complete-with-action action names string predicate)))))))

;;;###autoload
(defun selinux-mode-find-definition ()
  "Prompt for a SELinux symbol from all candidates and find its definition."
  (interactive)
  (let* ((prompt "Find definitions of: ")
         (identifier
          (if (selinux-mode--consult-available-p)
              (selinux-mode--consult-read-xref-identifier prompt)
            (let ((id (completing-read
                       prompt
                       (xref-backend-identifier-completion-table
                        'selinux-mode-xref)
                       nil nil nil
                       'xref--read-identifier-history nil t)))
              (if (equal id "")
                  (user-error "No identifier selected")
                id)))))
    (xref-find-definitions identifier)))

(defun selinux-mode--all-symbol-names ()
  "Return sorted unique names of all known SELinux policy symbols."
  (sort (delete-dups
         (append
          (selinux-mode-interface-names)
          (selinux-mode--local-type-names)
          (selinux-mode--local-boolean-names)
          (selinux-mode--local-declaration-names "attribute")
          (selinux-mode--local-declaration-names "role")
          (selinux-mode--local-declaration-names "user")
          (selinux-mode--local-declaration-names "policycap")
          (selinux-mode--local-declaration-names "sid")
          (selinux-mode--local-declaration-names "perms")
          (selinux-mode--local-declaration-names "class-set")
          (selinux-mode--policy-info-names "type")
          (selinux-mode--policy-info-names "attribute")
          (selinux-mode--policy-info-names "role")
          (selinux-mode--policy-info-names "user")
          (selinux-mode--policy-info-names "boolean")
          (selinux-mode--policy-info-names "class")
          (selinux-mode--policy-info-names "permission")
          (selinux-mode--policy-info-names "sid")
          (selinux-mode--policy-info-names "policycap")))
        #'string<))

(defconst selinux-mode--policy-info-kind-keys
  '(("permission" . :permissions)
    ("class" . :classes)
    ("attribute" . :attributes)
    ("role" . :roles)
    ("user" . :users)
    ("boolean" . :booleans)
    ("sid" . :sids)
    ("policycap" . :policycaps)
    ("type" . :types))
  "Alist mapping completion kinds to `seinfo' policy-info plist keys.")

(defun selinux-mode--kind-display-name (kind)
  "Return a user-facing name for symbol KIND."
  (cond
   ((member kind '("gen_bool" "gen_tunable" "bool" "tunable"))
    "boolean")
   ((member kind '("typealias" "typebounds"))
    "type")
   ((equal kind "attribute_role") "attribute")
   ((equal kind "roleattribute") "role")
   ((equal kind "userattribute") "user")
   ((equal kind "common") "class")
   ((equal kind "perms") "permission set")
   ((equal kind "class-set") "class set")
   (t kind)))

(defun selinux-mode--symbol-kinds (name)
  "Return sorted known SELinux symbol kinds for NAME."
  (let (kinds)
    (dolist (entry (selinux-mode-interface-entries name))
      (cl-pushnew (selinux-mode-entry-kind entry) kinds :test #'equal))
    (dolist (kind (selinux-mode--policy-info-kinds name))
      (cl-pushnew kind kinds :test #'equal))
    (when (null kinds)
      (dolist (kind '("type" "boolean" "attribute" "role" "user"
                      "policycap" "sid" "perms" "class-set"))
        (when (selinux-mode--local-declaration-entry name kind)
          (push kind kinds))))
    (sort kinds #'string<)))

(defun selinux-mode--xref-candidates-for-kind (names kind)
  "Return candidates from NAMES that belong to KIND."
  (cond
   ((member kind '("interface" "macro" "perms" "class-set"))
    (let ((valid (make-hash-table :test #'equal)))
      (dolist (name names)
        (when (or (cl-some (lambda (entry)
                             (equal (selinux-mode-entry-kind entry)
                                    kind))
                           (selinux-mode-interface-entries name))
                  (and (member kind '("perms" "class-set"))
                       (selinux-mode--local-declaration-entry name kind)))
          (puthash name t valid)))
      (cl-remove-if-not (lambda (name) (gethash name valid)) names)))
   ((equal kind "type")
    (let ((local (make-hash-table :test #'equal)))
      (dolist (name (selinux-mode--local-type-names))
        (puthash name t local))
      (cl-remove-if-not
       (lambda (name)
         (or (gethash name local)
             (member "type" (selinux-mode--policy-info-kinds name))
             (cl-some (lambda (entry)
                        (equal (selinux-mode-entry-kind entry) "type"))
                      (selinux-mode-interface-entries name))))
       names)))
   ((equal kind "boolean")
    (let ((local (make-hash-table :test #'equal)))
      (dolist (name (selinux-mode--local-boolean-names))
        (puthash name t local))
      (cl-remove-if-not
       (lambda (name)
         (or (gethash name local)
             (selinux-mode--policy-info-kind-p name "boolean")))
       names)))
   ((assoc kind selinux-mode--policy-info-kind-keys)
    (let ((valid (make-hash-table :test #'equal)))
      (dolist (name (selinux-mode--policy-info-names kind))
        (puthash name t valid))
      (when (member kind '("attribute" "role" "user"
                           "sid" "policycap"))
        (dolist (name (selinux-mode--local-declaration-names kind))
          (puthash name t valid)))
      (cl-remove-if-not (lambda (name) (gethash name valid)) names)))
   (t
    (cl-remove-if-not
     (lambda (name) (member kind (selinux-mode--symbol-kinds name)))
     names))))

(defun selinux-mode--xref-identifier-annotation (candidate)
  "Return kind annotation text for xref completion CANDIDATE."
  (let ((kinds (selinux-mode--symbol-kinds candidate)))
    (when kinds
      (concat "  "
              (mapconcat #'selinux-mode--kind-display-name kinds ", ")))))

(defun selinux-mode--xref-report-symbol-kind ()
  "Report the kind of the symbol at the xref jump target."
  (when (derived-mode-p 'selinux-mode)
    (let* ((item (and (boundp 'xref-current-item) xref-current-item))
           (summary (and item (xref-item-summary item)))
           (name nil)
           (kinds nil))
      (cond
       ((and summary
             (string-match
              "\\`\\([a-z-]+\\) \\([A-Za-z_][A-Za-z0-9_]*\\)\\'"
              summary))
        (setq kinds (list (match-string 1 summary))
              name (match-string 2 summary)))
       (t
        (setq name (selinux-mode--xref-identifier-at-point)
              kinds (and name (selinux-mode--symbol-kinds name)))))
      (when (and name kinds)
        (message "%s: %s" name
                 (mapconcat #'selinux-mode--kind-display-name
                            kinds ", "))))))

;;; Policy symbol information from seinfo

(defun selinux-mode--make-symbol-table ()
  "Create an empty symbol lookup table."
  (make-hash-table :test #'equal))

(defun selinux-mode--empty-policy-info ()
  "Return an empty policy info plist."
  (list :types (selinux-mode--make-symbol-table)
        :attributes (selinux-mode--make-symbol-table)
        :roles (selinux-mode--make-symbol-table)
        :users (selinux-mode--make-symbol-table)
        :booleans (selinux-mode--make-symbol-table)
        :classes (selinux-mode--make-symbol-table)
        :permissions (selinux-mode--make-symbol-table)
        :sids (selinux-mode--make-symbol-table)
        :policycaps (selinux-mode--make-symbol-table)
        :permission-classes (selinux-mode--make-symbol-table)
        :permission-owners (selinux-mode--make-symbol-table)))

(defun selinux-mode--lists-to-policy-info (data)
  "Convert serialized policy DATA plist into hash-table policy info."
  (let ((info (selinux-mode--empty-policy-info)))
    (dolist (key (list :types :attributes :roles :users :booleans
                       :classes :permissions :sids :policycaps))
      (let ((table (plist-get info key)))
        (dolist (name (plist-get data key))
          (puthash name t table))))
    (let ((table (plist-get info :permission-classes)))
      (dolist (entry (plist-get data :permission-classes))
        (puthash (car entry) (cdr entry) table)))
    (let ((table (plist-get info :permission-owners)))
      (dolist (entry (plist-get data :permission-owners))
        (puthash (car entry) (cdr entry) table)))
    (plist-put info :policy-file (plist-get data :policy-file))
    info))

(defun selinux-mode--class-effective-permissions
    (class classes class-parents class-own common-perms &optional seen)
  "Return effective permissions for CLASS.
CLASSES is the list of class names, CLASS-PARENTS maps class to parents,
CLASS-OWN maps class to own permissions, COMMON-PERMS maps common to
permissions, and SEEN tracks visited classes to avoid cycles."
  (let ((seen (cons class (or seen nil))))
    (append
     (gethash class class-own)
     (cl-mapcan
      (lambda (parent)
        (cond
         ((and (member parent classes)
               (not (equal parent class))
               (not (member parent seen)))
          (selinux-mode--class-effective-permissions
           parent classes class-parents class-own common-perms seen))
       (t (gethash parent common-perms))))
     (gethash class class-parents)))))

(defun selinux-mode--refpolicy-flask-files ()
  "Return FLASK class and access-vector source files in refpolicy dirs."
  (let (files)
    (dolist (directory (selinux-mode--refpolicy-directories))
      (dolist (relative '("policy/flask/security_classes"
                          "policy/flask/access_vectors"
                          "flask/security_classes"
                          "flask/access_vectors"))
        (let ((file (expand-file-name relative directory)))
          (when (file-readable-p file)
            (cl-pushnew file files :test #'equal)))))
    (sort files #'string<)))

(defun selinux-mode--refpolicy-cil-files ()
  "Return CIL source files in configured refpolicy directories."
  (let (files)
    (dolist (directory (selinux-mode--refpolicy-directories))
      (when (file-directory-p directory)
        (setq files
              (append files
                      (directory-files-recursively directory "\\.cil\\'")))))
    (sort (delete-dups files) #'string<)))

(defun selinux-mode--refpolicy-booleans-conf-files ()
  "Return refpolicy `booleans.conf' files."
  (let (files)
    (dolist (directory (selinux-mode--refpolicy-directories))
      (dolist (relative '("policy/booleans.conf" "booleans.conf"))
        (let ((file (expand-file-name relative directory)))
          (when (file-readable-p file)
            (cl-pushnew file files :test #'equal)))))
    (sort files #'string<)))

(defun selinux-mode--refpolicy-boolean-defaults ()
  "Return hash table of refpolicy boolean names to default string values."
  (let* ((files (selinux-mode--refpolicy-booleans-conf-files))
         (fingerprints
          (mapcar (lambda (file)
                    (cons file (selinux-mode--file-fingerprint file)))
                  files))
         (cache selinux-mode--boolean-defaults-cache))
    (if (and cache
             (equal (plist-get cache :fingerprints) fingerprints))
        (plist-get cache :defaults)
      (let ((defaults (make-hash-table :test #'equal)))
        (dolist (file files)
          (with-temp-buffer
            (insert-file-contents file)
            (goto-char (point-min))
            (while (re-search-forward
                    (concat "^[ \t]*\\([A-Za-z_][A-Za-z0-9_]*\\)"
                            "[ \t]*=[ \t]*\\(true\\|false\\)"
                            "[ \t]*\\(?:#.*\\)?$")
                    nil t)
              (puthash (match-string-no-properties 1)
                       (match-string-no-properties 2)
                       defaults)
              (forward-line 1))))
        (setq selinux-mode--boolean-defaults-cache
              (list :fingerprints fingerprints :defaults defaults))
        defaults))))

(defun selinux-mode--boolean-default (name)
  "Return the configured default value string for boolean NAME, or nil."
  (gethash name (selinux-mode--refpolicy-boolean-defaults)))

(defun selinux-mode--refpolicy-modules-conf-files ()
  "Return refpolicy `modules.conf' files."
  (let (files)
    (dolist (directory (selinux-mode--refpolicy-directories))
      (dolist (relative '("policy/modules.conf" "modules.conf"))
        (let ((file (expand-file-name relative directory)))
          (when (file-readable-p file)
            (cl-pushnew file files :test #'equal)))))
    (sort files #'string<)))

(defun selinux-mode--refpolicy-modules-info ()
  "Return hash table of refpolicy module metadata from `modules.conf'."
  (let* ((files (selinux-mode--refpolicy-modules-conf-files))
         (fingerprints
          (mapcar (lambda (file)
                    (cons file (selinux-mode--file-fingerprint file)))
                  files))
         (cache selinux-mode--modules-info-cache))
    (if (and cache
             (equal (plist-get cache :fingerprints) fingerprints))
        (plist-get cache :modules)
      (let ((modules (make-hash-table :test #'equal)))
        (dolist (file files)
          (with-temp-buffer
            (insert-file-contents file)
            (goto-char (point-min))
            (let (layer module required description)
              (while (not (eobp))
                (let ((line (string-trim
                             (buffer-substring-no-properties
                              (line-beginning-position)
                              (line-end-position)))))
                  (cond
                   ((string-match "\\`# Layer:[ \t]*\\(.*\\)\\'" line)
                    (setq layer (string-trim (match-string 1 line))))
                   ((string-match "\\`# Module:[ \t]*\\(.*\\)\\'" line)
                    (setq module (string-trim (match-string 1 line))))
                   ((string-match-p "\\`# Required in base\\'" line)
                    (setq required t))
                   ((string-match "\\`#\\(?:[ \t]+\\(.*\\)\\)?\\'" line)
                    (let ((text (string-trim (or (match-string 1 line) ""))))
                      (when (and (not (string-empty-p text))
                                 (not (string-prefix-p "Layer:" text))
                                 (not (string-prefix-p "Module:" text))
                                 (not (string-prefix-p "Required in base"
                                                       text))
                                 (or layer module))
                        (push text description))))
                   ((string-match
                     (concat "\\`\\([^ \t=]+\\)[ \t]*=[ \t]*"
                             "\\(base\\|module\\|off\\)[ \t]*"
                             "\\(?:#.*\\)?\\'")
                     line)
                    (let ((name (match-string 1 line)))
                      (puthash name
                               (list :module (or module name)
                                     :layer layer
                                     :required required
                                     :status (match-string 2 line)
                                     :description
                                     (string-join
                                      (nreverse description) " "))
                               modules)
                      (setq layer nil module nil required nil
                            description nil)))))
                (forward-line 1)))))
        (setq selinux-mode--modules-info-cache
              (list :fingerprints fingerprints :modules modules))
        modules))))

(defun selinux-mode--module-info-for-file (file)
  "Return refpolicy module metadata plist for FILE, or nil."
  (when (and file
             (cl-some
              (lambda (directory)
                (string-prefix-p
                 (file-name-as-directory (expand-file-name directory))
                 (expand-file-name file)))
              (selinux-mode--refpolicy-directories)))
    (let ((module (file-name-sans-extension
                   (file-name-nondirectory file))))
      (gethash module (selinux-mode--refpolicy-modules-info)))))

(defun selinux-mode--module-info-for-entries (entries)
  "Return refpolicy module metadata for the first applicable ENTRY."
  (cl-some
   (lambda (entry)
     (selinux-mode--module-info-for-file
      (selinux-mode-entry-file entry)))
   entries))

(defun selinux-mode--cil-forms-in-buffer ()
  "Parse CIL forms in current buffer into nested token lists."
  (let (tokens)
    (goto-char (point-min))
    (while (re-search-forward
            (concat "\\(?:;[^\n]*\\)\\|"
                    "\"\\(?:[^\"\\\\]\\|\\\\.\\)*\"\\|"
                    "\\([()]\\)\\|"
                    "\\([^ \t\n();\"]+\\)")
            nil t)
      (cond
       ((match-beginning 1)
        (push (match-string-no-properties 1) tokens))
       ((match-beginning 2)
        (push (match-string-no-properties 2) tokens))))
    (let ((stack (list nil)))
      (dolist (token (nreverse tokens))
        (cond
         ((equal token "(")
          (push nil stack))
         ((equal token ")")
          (when (cdr stack)
            (let ((form (nreverse (pop stack))))
              (push form (car stack)))))
         (t
          (push token (car stack)))))
      (nreverse (car stack)))))

(defun selinux-mode--cil-form-symbols (form)
  "Return all non-keyword symbol strings nested in FORM."
  (cond
   ((stringp form) (list form))
   ((consp form)
    (mapcan #'selinux-mode--cil-form-symbols form))
   (t nil)))

(defun selinux-mode--collect-cil-class-info
    (forms classes class-parents class-own common-perms)
  "Collect CIL class/common declarations from FORMS into tables.
Return the updated CLASSES list."
  (let (new-classes)
  (cl-labels
      ((walk (form)
         (when (consp form)
           (pcase (car form)
             ("class"
              (when-let* ((name (nth 1 form)))
                (push name classes)
                (push name new-classes)
                (dolist (permission
                         (delete-dups
                          (mapcan #'selinux-mode--cil-form-symbols
                                  (cddr form))))
                  (puthash name
                           (cons permission (gethash name class-own))
                           class-own))))
             ("common"
              (when-let* ((name (nth 1 form)))
                (dolist (permission
                         (delete-dups
                          (mapcan #'selinux-mode--cil-form-symbols
                                  (cddr form))))
                  (puthash name
                           (cons permission (gethash name common-perms))
                           common-perms))))
             ("classcommon"
              (let ((class (nth 1 form))
                    (common (nth 2 form)))
                (when (and (stringp class) (stringp common))
                  (puthash class
                           (cons common (gethash class class-parents))
                           class-parents))))
             (_
              (dolist (child (cdr form))
                (when (consp child)
                  (walk child))))))))
    (dolist (form forms)
      (when (consp form)
        (walk form))))
    (append classes new-classes)))

(defun selinux-mode--parse-flask-source-info (files &optional cil-files)
  "Parse FLASK FILES and CIL-FILES into classes and permissions tables."
  (let ((classes nil)
        (class-parents (make-hash-table :test #'equal))
        (class-own (make-hash-table :test #'equal))
        (common-perms (make-hash-table :test #'equal)))
    (dolist (file files)
      (with-temp-buffer
        (insert-file-contents file)
        (goto-char (point-min))
        (if (string= (file-name-nondirectory file) "security_classes")
            (while (re-search-forward
                    "^[ \t]*class[ \t]+\\([A-Za-z_][A-Za-z0-9_]*\\)" nil t)
              (push (match-string-no-properties 1) classes))
          (let ((owner nil)
                (owner-name nil)
                (state 'outside)
                (in-braces nil))
            (while (not (eobp))
              (let* ((line (buffer-substring-no-properties
                            (line-beginning-position)
                            (line-end-position)))
                     (comment (string-match "#" line))
                     (code (if comment (substring line 0 comment) line))
                     (tokens nil)
                     (position 0))
                (while (string-match
                        "\\([A-Za-z_][A-Za-z0-9_]*\\|[{}]\\)"
                        code position)
                  (push (match-string 1 code) tokens)
                  (setq position (match-end 0)))
                (dolist (token (nreverse tokens))
                  (cond
                   (in-braces
                    (if (equal token "}")
                        (setq in-braces nil owner nil owner-name nil
                              state 'outside)
                      (when (and owner owner-name)
                        (pcase owner
                          ('class
                           (puthash owner-name
                                    (cons token
                                          (gethash owner-name class-own))
                                    class-own))
                          ('common
                           (puthash owner-name
                                    (cons token
                                          (gethash owner-name common-perms))
                                    common-perms))))))
                   ((member token '("class" "common"))
                    (setq owner (if (equal token "class")
                                    'class
                                  'common)
                          owner-name nil
                          state 'expect-name))
                   ((equal token "{")
                    (when owner-name
                      (setq in-braces t)))
                   ((equal token "}")
                    (setq owner nil owner-name nil in-braces nil
                          state 'outside))
                   ((eq state 'expect-name)
                    (setq owner-name token state 'outside)
                    (when (eq owner 'class)
                      (push token classes)))
                   ((equal token "inherits")
                    (setq state 'expect-inherits))
                   ((eq state 'expect-inherits)
                    (when (and (eq owner 'class) owner-name)
                      (puthash owner-name
                               (cons token
                                     (gethash owner-name class-parents))
                               class-parents))
                    (setq state 'outside))
                   (t nil)))
                (forward-line 1)))))))
    (dolist (file cil-files)
      (with-temp-buffer
        (insert-file-contents file)
        (setq classes
              (selinux-mode--collect-cil-class-info
               (selinux-mode--cil-forms-in-buffer)
               classes class-parents class-own common-perms))))
    (setq classes (delete-dups classes))
    (let ((permission-classes (make-hash-table :test #'equal))
          (permission-owners (make-hash-table :test #'equal)))
      (dolist (class classes)
        (let ((seen (make-hash-table :test #'equal)))
          (dolist (permission
                   (delete-dups
                    (selinux-mode--class-effective-permissions
                     class classes class-parents class-own common-perms)))
            (unless (gethash permission seen)
              (puthash permission t seen)
              (puthash permission
                       (cons class (gethash permission permission-classes))
                       permission-classes)))))
      (maphash
       (lambda (class own-permissions)
         (dolist (permission (delete-dups own-permissions))
           (puthash permission
                    (cons (format "class %s" class)
                          (gethash permission permission-owners))
                    permission-owners)))
       class-own)
      (maphash
       (lambda (common own-permissions)
         (dolist (permission (delete-dups own-permissions))
           (puthash permission
                    (cons (format "common %s" common)
                          (gethash permission permission-owners))
                    permission-owners)))
       common-perms)
      (let ((permission-classes-result (make-hash-table :test #'equal))
            (permission-owners-result (make-hash-table :test #'equal)))
        (maphash (lambda (permission class-list)
                   (puthash permission
                            (sort (delete-dups class-list) #'string<)
                            permission-classes-result))
                 permission-classes)
        (maphash (lambda (permission owner-list)
                   (puthash permission
                            (sort (delete-dups owner-list) #'string<)
                            permission-owners-result))
                 permission-owners)
        (list :classes (sort (delete-dups classes) #'string<)
              :permissions
              (sort (hash-table-keys permission-classes-result) #'string<)
              :permission-classes permission-classes-result
              :permission-owners permission-owners-result)))))

(defun selinux-mode--build-source-policy-info ()
  "Return policy symbol tables derived from configured refpolicy sources."
  (let* ((flask-files (selinux-mode--refpolicy-flask-files))
         (cil-files (selinux-mode--refpolicy-cil-files))
         (flask (selinux-mode--parse-flask-source-info
                 flask-files cil-files))
         (info (selinux-mode--empty-policy-info))
         (directories (selinux-mode--refpolicy-directories))
         (cache selinux-mode--refpolicy-types-cache)
         (table (and (selinux-mode--cache-valid-p
                      cache (list 'refpolicy directories))
                     (plist-get cache :table))))
    (dolist (name (plist-get flask :classes))
      (puthash name t (plist-get info :classes)))
    (dolist (name (plist-get flask :permissions))
      (puthash name t (plist-get info :permissions)))
    (maphash
     (lambda (permission class-list)
       (puthash permission class-list
                (plist-get info :permission-classes)))
     (plist-get flask :permission-classes))
    (maphash
     (lambda (permission owners)
       (puthash permission owners
                (plist-get info :permission-owners)))
     (plist-get flask :permission-owners))
    (when table
      (let ((attribute-names (make-hash-table :test #'equal)))
        ;; Collect non-type declarations first so names that only occur as
        ;; attributes in `type foo_t, attr;' are not also classified as types.
        (maphash
         (lambda (name entries)
           (dolist (entry entries)
             (unless (selinux-mode--entry-required-p entry)
             (pcase (selinux-mode-entry-kind entry)
                 ("boolean"
                  (puthash name t (plist-get info :booleans)))
                 ("attribute"
                  (puthash name t attribute-names)
                  (puthash name t (plist-get info :attributes)))
                 ("role"
                  (puthash name t (plist-get info :roles)))
                 ("user"
                  (puthash name t (plist-get info :users)))
                 ("sid"
                  (puthash name t (plist-get info :sids)))
                 ("policycap"
                  (puthash name t (plist-get info :policycaps)))))))
         table)
        (maphash
         (lambda (name entries)
           (when (and (not (gethash name attribute-names))
                      (cl-some
                       (lambda (entry)
                         (and (equal (selinux-mode-entry-kind entry) "type")
                              (not (selinux-mode--entry-required-p entry))))
                       entries))
             (puthash name t (plist-get info :types))))
         table)))
    (plist-put info :policy-file
               (or (car flask-files) "(refpolicy source)"))
    info))

(defun selinux-mode--refresh-source-policy-info ()
  "Rebuild source-derived policy info after refpolicy cache changes."
  (when (eq selinux-mode--policy-info-source 'source)
    (setq selinux-mode--policy-info-cache
          (selinux-mode--build-source-policy-info)
          selinux-mode--policy-kind-cache nil
          selinux-mode--completion-candidate-cache nil)
    (selinux-mode--refontify-policy-buffers)))

(defun selinux-mode--parse-seinfo-output ()
  "Parse `seinfo --all -x' output in the current buffer into a plist."
  (let ((types nil)
        (attributes nil)
        (roles nil)
        (users nil)
        (booleans nil)
        (classes nil)
        (permissions nil)
        (class-parents (make-hash-table :test #'equal))
        (class-own (make-hash-table :test #'equal))
        (common-perms (make-hash-table :test #'equal))
        (policy-file nil)
        (section nil)
        (in-permissions nil)
        (owner nil)
        (owner-name nil))
    (goto-char (point-min))
    (while (not (eobp))
      (let ((line (buffer-substring-no-properties
                   (line-beginning-position)
                   (line-end-position))))
        (cond
         ((string-match "\\`Statistics for policy file: \\(.+\\)\\'" line)
          (setq policy-file (match-string 1 line)))
         ((string-match "\\`\\([A-Z][A-Za-z0-9 ]*\\):" line)
          (setq section (match-string 1 line)
                in-permissions nil
                owner nil
                owner-name nil))
         ((and (member section '("Classes" "Commons"))
               (string-match "\\`[ \t]*\\([{}]\\)[ \t]*\\'" line))
          (setq in-permissions (string= (match-string 1 line) "{")))
         ((and in-permissions
               (member section '("Classes" "Commons"))
               owner-name
               (string-match
                "\\`[ \t]+\\([A-Za-z_][A-Za-z0-9_]*\\)[ \t]*\\'"
                line))
          (let ((permission (match-string 1 line)))
            (push permission permissions)
            (pcase owner
              ('class
               (puthash owner-name
                        (cons permission
                              (gethash owner-name class-own))
                        class-own))
              ('common
               (puthash owner-name
                        (cons permission
                              (gethash owner-name common-perms))
                        common-perms)))))
         ((equal section "Classes")
          (cond
           ((string-match
             "\\`[ \t]+class \\([A-Za-z_][A-Za-z0-9_]*\\)"
             line)
            (setq owner 'class
                  owner-name (match-string 1 line))
            (push owner-name classes))
           ((and owner-name
                 (string-match
                  "\\`[ \t]*inherits[ \t]+\\([A-Za-z_][A-Za-z0-9_]*\\)"
                  line))
            (puthash owner-name
                     (cons (match-string 1 line)
                           (gethash owner-name class-parents))
                     class-parents))))
         ((equal section "Commons")
          (when (string-match
                 "\\`[ \t]+common \\([A-Za-z_][A-Za-z0-9_]*\\)"
                 line)
            (setq owner 'common
                  owner-name (match-string 1 line))))
         ((equal section "Types")
          (when (string-match
                 "\\`[ \t]+type \\([A-Za-z_][A-Za-z0-9_]*\\)"
                 line)
            (push (match-string 1 line) types))
          (let ((position 0))
            (while (string-match
                    "\\balias \\([A-Za-z_][A-Za-z0-9_]*\\)"
                    line position)
              (push (match-string 1 line) types)
              (setq position (match-end 0)))))
         ((equal section "Type Attributes")
          (when (string-match
                 "\\`[ \t]+attribute \\([A-Za-z_][A-Za-z0-9_]*\\)"
                 line)
            (push (match-string 1 line) attributes)))
         ((equal section "Roles")
          (when (string-match
                 "\\`[ \t]+role \\([A-Za-z_][A-Za-z0-9_]*\\)"
                 line)
            (push (match-string 1 line) roles)))
         ((equal section "Users")
          (when (string-match
                 "\\`[ \t]+user \\([A-Za-z_][A-Za-z0-9_]*\\)"
                 line)
            (push (match-string 1 line) users)))
         ((equal section "Booleans")
          (when (string-match
                 "\\`[ \t]+bool \\([A-Za-z_][A-Za-z0-9_]*\\)"
                 line)
            (push (match-string 1 line) booleans))))
        (forward-line 1)))
    (let ((permission-classes (make-hash-table :test #'equal))
          (permission-owners (make-hash-table :test #'equal)))
      (dolist (class (delete-dups classes))
        (dolist (permission
                 (delete-dups
                  (selinux-mode--class-effective-permissions
                   class classes class-parents class-own common-perms)))
          (puthash permission
                   (cons class (gethash permission permission-classes))
                   permission-classes)))
      (let (result)
        (maphash
         (lambda (permission class-list)
           (push (cons permission
                   (sort (delete-dups class-list) #'string<))
                 result))
         permission-classes)
        (setq permission-classes
              (sort result (lambda (a b) (string< (car a) (car b))))))
      (maphash
       (lambda (class own-permissions)
         (dolist (permission own-permissions)
           (puthash permission
                    (cons (format "class %s" class)
                          (gethash permission permission-owners))
                    permission-owners)))
       class-own)
      (maphash
       (lambda (common own-permissions)
         (dolist (permission own-permissions)
           (puthash permission
                    (cons (format "common %s" common)
                          (gethash permission permission-owners))
                    permission-owners)))
       common-perms)
      (let (result)
        (maphash
         (lambda (permission owner-list)
           (push (cons permission (sort (delete-dups owner-list) #'string<))
                 result))
         permission-owners)
        (setq permission-owners
              (sort result (lambda (a b) (string< (car a) (car b))))))
      (list :policy-file policy-file
            :types (sort (delete-dups types) #'string<)
            :attributes (sort (delete-dups attributes) #'string<)
            :roles (sort (delete-dups roles) #'string<)
            :users (sort (delete-dups users) #'string<)
            :booleans (sort (delete-dups booleans) #'string<)
            :classes (sort (delete-dups classes) #'string<)
            :permissions (sort (delete-dups permissions) #'string<)
            :permission-classes permission-classes
            :permission-owners permission-owners))))

(defun selinux-mode--policy-info-fingerprint (file)
  "Return the current fingerprint for policy FILE."
  (selinux-mode--file-fingerprint file))

(defun selinux-mode--read-policy-info-cache ()
  "Return (VALID . DATA) from the policy info cache, or nil."
  (let ((file (selinux-mode--cache-file "seinfo-cache.json")))
    (when (file-readable-p file)
      (condition-case nil
          (let* ((object (selinux-mode--read-cache-json-file file))
                 (data (and object
                            (selinux-mode--cache-json-decode-policy-info
                             object))))
            (when (and (selinux-mode--cache-policy-info-payload-p data)
                       (equal (plist-get data :program)
                              selinux-mode-seinfo-program))
              (let* ((policy-file (plist-get data :policy-file))
                     (valid (equal (selinux-mode--policy-info-fingerprint
                                    policy-file)
                                   (plist-get data :fingerprint))))
                (cons valid data))))
        (error nil)))))

(defun selinux-mode--write-policy-info-cache (data)
  "Write policy info DATA to the disk cache."
  (let ((file (selinux-mode--cache-file "seinfo-cache.json")))
    (when (selinux-mode--cache-json-available-p)
      (selinux-mode--write-cache-json-file
       file
       (selinux-mode--cache-json-encode-policy-info data)))))

(defun selinux-mode--commit-policy-info-output ()
  "Parse seinfo output in current buffer, cache it, and update highlighting."
  (let* ((parsed (selinux-mode--parse-seinfo-output))
         (policy-file (plist-get parsed :policy-file)))
    (if (not (cl-some (lambda (key) (plist-get parsed key))
                      '(:types :attributes :roles :users :booleans
                        :classes :permissions :permission-classes
                        :permission-owners)))
        (progn
          (setq selinux-mode--policy-info-source nil)
          nil)
      (let ((data (append parsed
                          (list :version 2
                                :program selinux-mode-seinfo-program
                                :fingerprint
                                (selinux-mode--policy-info-fingerprint
                                 policy-file)))))
        (selinux-mode--write-policy-info-cache data)
        (setq selinux-mode--policy-info-cache
              (selinux-mode--lists-to-policy-info data)
              selinux-mode--policy-info-source 'seinfo
              selinux-mode--policy-kind-cache nil)
        (setq selinux-mode--completion-candidate-cache nil)
        (selinux-mode--refontify-policy-buffers)
        t))))

(defun selinux-mode--refresh-policy-info-sync ()
  "Synchronously load policy symbol data using `seinfo'."
  (when (and selinux-mode-use-seinfo
             (executable-find selinux-mode-seinfo-program))
    (with-temp-buffer
      (let ((status (ignore-errors
                      (call-process selinux-mode-seinfo-program
                                    nil t nil "--all" "-x"))))
        (when (and (integerp status) (zerop status))
          (selinux-mode--commit-policy-info-output))))))

(defun selinux-mode--policy-info-sentinel (process _event)
  "Handle completion of the asynchronous seinfo PROCESS."
  (when (memq (process-status process) '(exit signal))
    (let ((buffer (process-buffer process))
          (success (and (eq (process-status process) 'exit)
                        (zerop (process-exit-status process)))))
      (unwind-protect
          (if (and success (buffer-live-p buffer))
              (with-current-buffer buffer
                (unless (selinux-mode--commit-policy-info-output)
                  (selinux-mode--use-source-policy-info-fallback)))
            (unless (eq selinux-mode--policy-info-source 'seinfo)
              (selinux-mode--use-source-policy-info-fallback)))
        (when (buffer-live-p buffer)
          (kill-buffer buffer))
        (setq selinux-mode--policy-info-loading nil
              selinux-mode--policy-info-process nil)))))

(defun selinux-mode--use-source-policy-info-fallback ()
  "Replace policy info with data derived from refpolicy sources."
  (setq selinux-mode--policy-info-source 'source
        selinux-mode--policy-info-cache
        (selinux-mode--build-source-policy-info)
        selinux-mode--policy-kind-cache nil
        selinux-mode--completion-candidate-cache nil)
  (selinux-mode--refontify-policy-buffers))

(defun selinux-mode--start-policy-info-load ()
  "Start loading policy symbol data from `seinfo' asynchronously."
  (unless selinux-mode--policy-info-loading
    (setq selinux-mode--policy-info-loading t)
    (condition-case nil
        (setq selinux-mode--policy-info-process
              (make-process
               :name "selinux-mode-seinfo"
               :buffer (generate-new-buffer " *selinux-mode-seinfo*")
               :command (list selinux-mode-seinfo-program "--all" "-x")
               :connection-type 'pipe
               :noquery t
               :sentinel #'selinux-mode--policy-info-sentinel))
      (error
       (setq selinux-mode--policy-info-loading nil
             selinux-mode--policy-info-process nil)
       (selinux-mode--use-source-policy-info-fallback)))))

(defun selinux-mode--policy-info ()
  "Return cached policy symbol tables.
Read the disk cache synchronously; on a cache miss, load asynchronously in
interactive sessions and synchronously in batch sessions."
  (let ((settings (list selinux-mode-use-seinfo
                        selinux-mode-seinfo-program)))
    (when (and (not (eq selinux-mode--policy-info-cache :unset))
               (not (equal settings
                           selinux-mode--policy-info-settings-used)))
      (setq selinux-mode--policy-info-cache :unset
            selinux-mode--policy-info-source nil
            selinux-mode--policy-kind-cache nil
            selinux-mode--completion-candidate-cache nil)))
  (when (eq selinux-mode--policy-info-cache :unset)
    (let ((cached (and selinux-mode-use-seinfo
                       (selinux-mode--read-policy-info-cache))))
      (if (and cached (car cached))
          (setq selinux-mode--policy-info-cache
                (selinux-mode--lists-to-policy-info (cdr cached))
                selinux-mode--policy-info-source 'seinfo)
        (setq selinux-mode--policy-info-cache
              (selinux-mode--empty-policy-info)
              selinux-mode--policy-info-source nil)
        (cond
         ((or (not selinux-mode-use-seinfo)
              (not (executable-find selinux-mode-seinfo-program)))
          (selinux-mode--use-source-policy-info-fallback))
         ((and selinux-mode-async-load (not noninteractive))
          (selinux-mode--start-policy-info-load))
         (t
          (selinux-mode--refresh-policy-info-sync)
          (unless (eq selinux-mode--policy-info-source 'seinfo)
            (selinux-mode--use-source-policy-info-fallback)))))))
  (setq selinux-mode--policy-info-settings-used
        (list selinux-mode-use-seinfo selinux-mode-seinfo-program))
  selinux-mode--policy-info-cache)

(defun selinux-mode--preload-policy-data ()
  "Load cached policy data and schedule any missing background loads."
  (selinux-mode--policy-info)
  (selinux-mode--index)
  (selinux-mode--warm-refpolicy-declarations-async)
  (selinux-mode--schedule-refpolicy-refresh)
  (selinux-mode--warm-completion-candidates-async))

;;; Symbol classification

(defconst selinux-mode--identifier-regexp
  "\\_<\\([A-Za-z_][A-Za-z0-9_]*\\)\\_>"
  "Regexp matching a SELinux policy identifier.")

(defun selinux-mode--xref-face (name)
  "Return the font-lock face for NAME based on the definition index."
  (when-let* ((entry (ignore-errors (selinux-mode-interface-entry name)))
              (kind (selinux-mode-entry-kind entry)))
    (pcase kind
      ("interface" 'selinux-mode-interface-face)
      ("macro" 'selinux-mode-macro-face)
      ("perms" 'selinux-mode-perms-face)
      ("class-set" 'selinux-mode-class-set-face)
      ("type" 'selinux-mode-type-face)
      (_ 'selinux-mode-symbol-face))))

(defun selinux-mode--face-for-name (name)
  "Return the appropriate font-lock face for identifier NAME."
  (or (selinux-mode--xref-face name)
      (let ((info (selinux-mode--policy-info)))
        (cond
         ((gethash name (plist-get info :classes))
          'selinux-mode-class-face)
         ((gethash name (plist-get info :types))
          'selinux-mode-type-face)
         ((gethash name (plist-get info :attributes))
          'selinux-mode-attribute-face)
         ((gethash name (plist-get info :roles))
          'selinux-mode-role-face)
         ((gethash name (plist-get info :users))
          'selinux-mode-user-face)
         ((gethash name (plist-get info :booleans))
          'selinux-mode-boolean-face)
         ((gethash name (plist-get info :permissions))
          'selinux-mode-permission-face)
         ((string-suffix-p "_t" name) 'selinux-mode-type-face)
         ((string-suffix-p "_type" name) 'selinux-mode-attribute-face)
         ((string-suffix-p "_r" name) 'selinux-mode-role-face)
         ((string-suffix-p "_u" name) 'selinux-mode-user-face)
         ((string-suffix-p "_bool" name) 'selinux-mode-boolean-face)))))

(defvar selinux-mode--match-face nil
  "Face selected by the current `selinux-mode--match-symbol' match.")

(defun selinux-mode--match-symbol (limit)
  "Search for the next classified SELinux symbol up to LIMIT.
Set `selinux-mode--match-face' to its face."
  (let (found)
    (while (and (not found)
                (re-search-forward selinux-mode--identifier-regexp limit t))
      (let* ((match-data (match-data))
             (start (match-beginning 1))
             (name (match-string-no-properties 1)))
        (unwind-protect
            (let ((syntax (save-excursion (syntax-ppss start))))
              (unless (or (nth 3 syntax)
                          (nth 4 syntax)
                          (get-text-property start 'face))
                (when-let* ((face (selinux-mode--face-for-name name)))
                  (setq selinux-mode--match-face face
                        found t))))
          (set-match-data match-data))))
    found))

;;; Keyword lists

(defconst selinux-mode-policy-rule-keywords
  '("allow" "allowxperm" "auditallow" "auditallowxperm"
    "dontaudit" "dontauditxperm" "neverallow" "neverallowxperm"
    "type_transition" "type_change" "type_member"
    "role_transition" "role_allow" "range_transition"
    "constrain" "mlsconstrain" "validatetrans" "mlsvalidatetrans"
    "genfscon" "fs_use_xattr" "fs_use_task" "fs_use_trans"
    "portcon" "nodecon" "netifcon" "sid_context" "context")
  "SELinux policy rule keywords.")

(defconst selinux-mode-policy-declaration-keywords
  '("type" "typealias" "typeattribute" "typebounds"
    "attribute" "attribute_role"
    "role" "roleattribute"
    "user" "userrole" "userattribute"
    "bool" "tunable"
    "class" "common" "classcommon" "classorder"
    "sid" "sidorder" "sens" "cat" "level"
    "policycap" "default_user" "default_role" "default_type"
    "default_range")
  "SELinux policy declaration keywords.")

(defconst selinux-mode-constraint-keywords
  '("u1" "u2" "r1" "r2" "t1" "t2" "l1" "l2" "h1" "h2"
    "dom" "domby" "incomp" "eq" "neq" "and" "or" "not")
  "SELinux constraint and MLS expression keywords and operators.")

(defconst selinux-mode-policy-m4-keywords
  '("define" "interface" "template" "policy_module" "module"
    "require" "gen_require" "optional" "optional_policy"
    "tunable_policy" "ifdef" "ifndef" "else" "endif"
    "include" "m4_include" "dnl" "divert" "undivert"
    "pushdef" "popdef" "ifelse" "refpolicywarn" "refpolerr"
    "gen_bool" "gen_tunable" "gen_user" "gen_context")
  "m4 and refpolicy control keywords.")

(defconst selinux-mode-fc-keywords
  '("gen_context" "gen_user" "genfscon")
  "Keywords used in SELinux file context files.")

(defconst selinux-mode-cil-keywords
  '("allow" "allowxperm" "auditallow" "auditallowxperm"
    "dontaudit" "dontauditxperm" "neverallow" "neverallowxperm"
    "type" "typealias" "typeattribute" "typeattributeset"
    "typebounds" "typepermissive" "type_transition" "type_change"
    "type_member" "role" "roleattributeset" "role_transition"
    "user" "userrole" "userrange" "boolean" "tunable"
    "class" "common" "classcommon" "classorder" "common"
    "sid" "sidorder" "sidcontext" "sens" "cat" "level"
    "range_transition" "context" "constrain" "mlsconstrain"
    "validatetrans" "mlsvalidatetrans" "genfscon"
    "fs_use_xattr" "fs_use_task" "fs_use_trans"
    "portcon" "nodecon" "netifcon")
  "Keywords used in SELinux CIL files.")

;;; Font-lock keyword definitions

(defconst selinux-mode-policy-font-lock-keywords
  (let ((rule-regexp (regexp-opt selinux-mode-policy-rule-keywords 'words))
        (decl-regexp
         (regexp-opt selinux-mode-policy-declaration-keywords 'words))
        (constraint-regexp
         (regexp-opt selinux-mode-constraint-keywords 'words))
        (m4-regexp (regexp-opt selinux-mode-policy-m4-keywords 'words)))
    `((,rule-regexp (0 'selinux-mode-keyword-face))
      (,decl-regexp (0 'selinux-mode-keyword-face))
      (,constraint-regexp (0 'selinux-mode-constraint-face))
      (,m4-regexp (0 'selinux-mode-m4-face))
      ;; interface/template/define names
      ("\\<\\(interface\\|template\\)(\`\\([A-Za-z_][A-Za-z0-9_]*\\)',"
       (1 'selinux-mode-m4-face)
       (2 'selinux-mode-definition-face))
      ("\\<\\(define\\)(\`\\([A-Za-z_][A-Za-z0-9_]*\\)',"
       (1 'selinux-mode-m4-face)
       (2 'selinux-mode-definition-face))
      ;; declaration names
      ("\\<\\(type\\|typealias\\|typeattribute\\)\\_>[ \t]+\\([A-Za-z_][A-Za-z0-9_]*\\)"
       (2 'selinux-mode-type-face))
      ("\\<\\(attribute\\)\\_>[ \t]+\\([A-Za-z_][A-Za-z0-9_]*\\)"
       (2 'selinux-mode-attribute-face))
      ("\\<\\(attribute_role\\|role\\|roleattribute\\)\\_>[ \t]+\\([A-Za-z_][A-Za-z0-9_]*\\)"
       (2 'selinux-mode-role-face))
      ("\\<\\(user\\|userattribute\\)\\_>[ \t]+\\([A-Za-z_][A-Za-z0-9_]*\\)"
       (2 'selinux-mode-user-face))
      ("\\<\\(bool\\|tunable\\|gen_bool\\|gen_tunable\\)\\_>[ \t(]*\\([A-Za-z_][A-Za-z0-9_]*\\)"
       (2 'selinux-mode-boolean-face))
      ;; security contexts (user:role:type[:level])
      ("\\_<\\([A-Za-z_][A-Za-z0-9_]*\\):\\([A-Za-z_][A-Za-z0-9_]*\\):\\([A-Za-z_][A-Za-z0-9_]*\\)\\(?::\\([^ \t\n;,)]+\\)\\)?"
       (1 'selinux-mode-user-face)
       (2 'selinux-mode-role-face)
       (3 'selinux-mode-type-face)
       (4 'selinux-mode-context-face nil t))
      ;; macro arguments and m4 quotes
      ("\\$\\(?:[0-9]+\\|[*@#?]\\)" (0 'selinux-mode-parameter-face))
      ("[`']" (0 'selinux-mode-m4-quote-face))
      ;; all remaining classified identifiers
      (selinux-mode--match-symbol (0 selinux-mode--match-face)))))

(defconst selinux-mode-fc-font-lock-keywords
  `(;; path pattern at the beginning of a line
    ("^[^ \t\n#][^ \t\n]*" (0 'selinux-mode-path-face))
    ;; file type field (--, -d, ...)
    ("^[ \t]*[^ \t\n]+[ \t]+\\(--\\|-[A-Za-z]+\\)\\_>"
     (1 'selinux-mode-keyword-face))
    ;; security context user:role:type[:level]
    ("\\_<\\([A-Za-z_][A-Za-z0-9_]*\\):\\([A-Za-z_][A-Za-z0-9_]*\\):\\([A-Za-z_][A-Za-z0-9_]*\\)\\(?::\\([^ \t\n;,)]+\\)\\)?"
     (1 'selinux-mode-user-face)
     (2 'selinux-mode-role-face)
     (3 'selinux-mode-type-face)
     (4 'selinux-mode-context-face nil t))
    ("\\_<gen_context\\_>" (0 'selinux-mode-m4-face))
    ("\\_<gen_context\\_>[ \t]*([^,)]*,\\([^), \t]+\\)"
     (1 'selinux-mode-context-face))
    ("<<none>>" (0 'selinux-mode-m4-face))
    (selinux-mode--match-symbol (0 selinux-mode--match-face))))

(defconst selinux-mode-cil-font-lock-keywords
  (let ((keyword-regexp (regexp-opt selinux-mode-cil-keywords 'words)))
    `((,keyword-regexp (0 'selinux-mode-keyword-face))
      (selinux-mode--match-symbol (0 selinux-mode--match-face)))))

(defconst selinux-mode-policy-font-lock-defaults
  (list selinux-mode-policy-font-lock-keywords nil nil nil nil))

(defconst selinux-mode-fc-font-lock-defaults
  (list selinux-mode-fc-font-lock-keywords nil nil nil nil))

(defconst selinux-mode-cil-font-lock-defaults
  (list selinux-mode-cil-font-lock-keywords nil nil nil nil))

(defconst selinux-mode-policy-keywords
  (append selinux-mode-policy-rule-keywords
          selinux-mode-policy-declaration-keywords
          selinux-mode-policy-m4-keywords))

;;; Completion at point

(defconst selinux-mode--builtin-kind-prefixes
  '(("interface" . "interface:")
    ("macro" . "macro:")
    ("perms" . "perms:")
    ("class-set" . "class-set:")
    ("type" . "type:")
    ("attribute" . "attribute:")
    ("role" . "role:")
    ("user" . "user:")
    ("boolean" . "boolean:")
    ("sid" . "sid:")
    ("policycap" . "policycap:")
    ("class" . "class:")
    ("permission" . "permission:"))
  "Built-in kind display prefixes, including additions across versions.")

(defconst selinux-mode--builtin-kind-shorthands
  '(("ps" . "perms")
    ("cs" . "class-set")
    ("m" . "macro")
    ("i" . "interface")
    ("t" . "type")
    ("a" . "attribute")
    ("r" . "role")
    ("u" . "user")
    ("b" . "boolean")
    ("s" . "sid")
    ("pc" . "policycap")
    ("c" . "class")
    ("p" . "permission")
    ("perms" . "perms")
    ("class-set" . "class-set")
    ("macro" . "macro")
    ("interface" . "interface")
    ("type" . "type")
    ("attribute" . "attribute")
    ("role" . "role")
    ("user" . "user")
    ("boolean" . "boolean")
    ("sid" . "sid")
    ("policycap" . "policycap")
    ("class" . "class")
    ("permission" . "permission"))
  "Built-in kind shorthands, including additions across versions.")

(defcustom selinux-mode-kind-prefixes
  (copy-tree selinux-mode--builtin-kind-prefixes)
  "Alist mapping SELinux definition kinds to display prefixes.

The prefixes are shown in the completion UI via `:affixation-function';
the completed text itself remains the bare identifier."
  :type '(alist :key-type string :value-type string)
  :group 'selinux-mode)

(defcustom selinux-mode-kind-shorthands
  (copy-tree selinux-mode--builtin-kind-shorthands)
  "Alist of completion input prefixes and definition kinds.

Typing e.g. `m:test' at point restricts completion to macro names
fuzzily matching `test'.  `m:', `i:', `ps:', `cs:', `t:', `a:', `r:',
`u:', `b:', `s:', `pc:', `c:', and `p:' alone list all macros,
interfaces, permission sets, class sets, types, attributes, roles,
users, booleans, SIDs, policy capabilities, classes, and individual
permissions respectively."
  :type '(alist :key-type string :value-type string)
  :group 'selinux-mode)

;; `defcustom' deliberately preserves an existing value when a library is
;; reloaded in a running Emacs.  Merge in built-in entries added since the
;; variable was initialized so reloading picks up new kind prefixes/shorthands
;; without discarding user customizations.
(dolist (entry selinux-mode--builtin-kind-prefixes)
  (unless (assoc (car entry) selinux-mode-kind-prefixes)
    (setq selinux-mode-kind-prefixes
          (append selinux-mode-kind-prefixes (list entry)))))
(dolist (entry selinux-mode--builtin-kind-shorthands)
  (unless (assoc (car entry) selinux-mode-kind-shorthands)
    (setq selinux-mode-kind-shorthands
          (append selinux-mode-kind-shorthands (list entry)))))

(defun selinux-mode--kind-prefix-parse (string)
  "Return (KIND REMAINDER) if STRING starts with a kind prefix."
  (let (found found-length)
    (dolist (entry selinux-mode-kind-shorthands)
      (let ((token (concat (car entry) ":")))
        (when (and (string-prefix-p token string)
                   (or (null found-length)
                       (> (length token) found-length)))
          (setq found (list (cdr entry)
                            (substring string (length token)))
                found-length (length token)))))
    found))

(defun selinux-mode--strip-kind-prefix (identifier)
  "Return IDENTIFIER with a leading kind prefix removed, if present."
  (let ((parsed (selinux-mode--kind-prefix-parse identifier)))
    (if parsed (cadr parsed) identifier)))

(defconst selinux-mode--consult-kind-narrow-chars
  '((?i . "interface")
    (?m . "macro")
    (?P . "perms")
    (?C . "class-set")
    (?t . "type")
    (?a . "attribute")
    (?r . "role")
    (?u . "user")
    (?b . "boolean")
    (?s . "sid")
    (?K . "policycap")
    (?c . "class")
    (?p . "permission"))
  "Mapping from Consult narrowing keys to SELinux symbol kinds.")

(defconst selinux-mode--consult-narrow-keys
  '((?i . "i: interface")
    (?m . "m: macro")
    (?P . "ps: permission set")
    (?C . "cs: class set")
    (?t . "t: type")
    (?a . "a: attribute")
    (?r . "r: role")
    (?u . "u: user")
    (?b . "b: boolean")
    (?s . "s: sid")
    (?K . "pc: policycap")
    (?c . "c: class")
    (?p . "p: permission"))
  "Consult narrowing keys and descriptions for SELinux symbol kinds.")

(defun selinux-mode--consult-narrow-key-for-input (text)
  "Return the internal narrowing key for kind prefix TEXT, or nil."
  (cl-some
   (lambda (entry)
     (let* ((prefix (car entry))
            (kind (cdr entry))
            (key (car (rassoc kind selinux-mode--consult-kind-narrow-chars))))
       (when (and key
                  (or (equal text prefix)
                      (equal text (concat prefix ":"))))
         key)))
   selinux-mode-kind-shorthands))

(defun selinux-mode--consult-narrow-space ()
  "Narrow SELinux symbol completion by kind when prefix + SPC is typed."
  (interactive)
  (if-let* ((key (selinux-mode--consult-narrow-key-for-input
                  (minibuffer-contents-no-properties))))
      (progn
        (delete-minibuffer-contents)
        (consult-narrow key))
    (let ((last-command-event ?\s))
      (self-insert-command 1))))

(defun selinux-mode--consult-narrow-predicate (names)
  "Return a Consult narrowing predicate over symbol NAMES."
  (let ((cache (make-hash-table :test #'eq)))
    (lambda (candidate)
      (let ((key (and (boundp 'consult--narrow)
                      (symbol-value 'consult--narrow))))
        (or (null key)
            (let* ((kind (cdr (assq key
                                    selinux-mode--consult-kind-narrow-chars)))
                   (table
                    (and kind
                         (or (gethash key cache)
                             (puthash
                              key
                              (let ((set (make-hash-table :test #'equal)))
                                (dolist (name
                                         (selinux-mode--xref-candidates-for-kind
                                          names kind))
                                  (puthash name t set))
                                set)
                              cache)))))
              (and table
                   (gethash (substring-no-properties candidate)
                            table))))))))

(defun selinux-mode--consult-available-p ()
  "Return non-nil when Consult is available."
  (or (and (fboundp 'consult--read)
           (fboundp 'consult-narrow))
      (condition-case nil
          (progn
            (require 'consult nil t)
            (and (fboundp 'consult--read)
                 (fboundp 'consult-narrow)))
        (error nil))))

(defun selinux-mode--consult-read-xref-identifier (prompt &optional default)
  "Read a SELinux symbol with Consult kind narrowing.
PROMPT is the minibuffer prompt; DEFAULT is the default identifier."
  (require 'consult)
  (let* ((names (selinux-mode--all-symbol-names))
         (keymap (let ((map (make-sparse-keymap)))
                   (define-key map (kbd "SPC")
                     #'selinux-mode--consult-narrow-space)
                   map))
         (selected
          (consult--read
           names
           :prompt prompt
           :require-match nil
           :history 'xref--read-identifier-history
           :default default
           :sort nil
           :category 'selinux-mode-xref
           :annotate #'selinux-mode--xref-identifier-annotation
           :keymap keymap
           :narrow (list :predicate
                         (selinux-mode--consult-narrow-predicate names)
                         :keys selinux-mode--consult-narrow-keys))))
    (if (equal selected "")
        (or default
            (user-error "There is no default identifier"))
      (substring-no-properties selected))))

(defun selinux-mode--xref-prompt-requested-p ()
  "Return non-nil when xref would prompt for an identifier."
  (or current-prefix-arg
      (not (selinux-mode--xref-identifier-at-point))
      (let ((value (and (boundp 'xref-prompt-for-identifier)
                        xref-prompt-for-identifier)))
        (cond
         ((eq value t) t)
         ((null value) nil)
         ((eq (car-safe value) 'not)
          (not (memq this-command (cdr value))))
         (t (memq this-command value))))))

(defun selinux-mode--xref-read-identifier (orig prompt &optional kind)
  "Read an xref identifier, using Consult kind-narrowing in SELinux buffers."
  (if (and (derived-mode-p 'selinux-mode)
           (null kind)
           (selinux-mode--xref-prompt-requested-p)
           (selinux-mode--consult-available-p))
      (selinux-mode--consult-read-xref-identifier
       prompt (selinux-mode--xref-identifier-at-point))
    (funcall orig prompt kind)))

(unless (advice-member-p #'selinux-mode--xref-read-identifier
                         'xref-read-identifier)
  (advice-add 'xref-read-identifier :around
              #'selinux-mode--xref-read-identifier))

(defun selinux-mode--completion-bounds ()
  "Return (START END KIND KIND-PREFIX) for the completion context, or nil.

START..END is the region to replace; an optional kind prefix (`m:', `i:',
`ps:', `cs:', `t:', `a:', `r:', `u:', `b:', `c:', `p:', or their long
names) is returned separately in KIND-PREFIX and is not part of the
completion region."
  (when (and (or (derived-mode-p 'selinux-mode)
                 (selinux-mode-policy-buffer-p))
             (not (save-excursion
                    (beginning-of-line)
                    (looking-at-p "[ \t]*[#;]"))))
    (let* ((end (point))
           (identifier-start
            (save-excursion
              (skip-chars-backward "A-Za-z0-9_")
              (point)))
           (kind nil)
           (kind-prefix nil))
      (dolist (entry selinux-mode-kind-shorthands)
        (let* ((token (concat (car entry) ":"))
               (token-start (- identifier-start (length token))))
          (when (and (>= (- identifier-start (point-min)) (length token))
                     (string= (buffer-substring-no-properties
                               token-start
                               identifier-start)
                              token)
                     (or (= token-start (point-min))
                         (let ((before (char-before token-start)))
                           (not (and before
                                     (or (and (>= before ?a) (<= before ?z))
                                         (and (>= before ?A) (<= before ?Z))
                                         (and (>= before ?0) (<= before ?9))
                                         (= before ?_)))))))
            (setq kind (cdr entry)
                  kind-prefix token))))
      (when (or kind-prefix
                (> end identifier-start)
                (bobp)
                (memq (char-before) (list ?\s ?\t ?\n ?\())
                (selinux-mode--class-context-p))
        (list identifier-start end kind kind-prefix)))))

(defun selinux-mode--local-types-scope ()
  "Return a scope key for project-local lookups.
Use the project root when available so buffers in different
subdirectories of one project share the same cache; otherwise use the
buffer's directory."
  (let* ((file (buffer-file-name))
         (directory (if file (file-name-directory file) default-directory))
         (project (and (fboundp 'project-current)
                       (ignore-errors (project-current nil directory))))
         (root (and project (ignore-errors (project-root project)))))
    (if root
        (list (expand-file-name root))
      (list nil (and directory (expand-file-name directory))))))

(defun selinux-mode--policy-source-file-p (file)
  "Return non-nil if FILE can contain policy type declarations."
  (or (member (downcase (or (file-name-extension file) ""))
              '("te" "if" "spt" "cil"))
      (selinux-mode--boolean-policy-file-p file)
      (selinux-mode--refpolicy-config-file-p file)))

(defun selinux-mode--fc-file-p (file)
  "Return non-nil if FILE is a `.fc' file context file."
  (string= (downcase (or (file-name-extension file) "")) "fc"))

(defun selinux-mode--entries-from-file (file cil)
  "Return type declaration entries from FILE, or its live buffer.
When CIL is non-nil, parse CIL declarations."
  (let ((buffer (and file (find-buffer-visiting file))))
    (if (and buffer (buffer-live-p buffer) (buffer-modified-p buffer))
        (with-current-buffer buffer
          (selinux-mode--declaration-entries-in-buffer file cil))
      (when (and file (file-readable-p file))
        (with-temp-buffer
          (insert-file-contents file)
          (selinux-mode--declaration-entries-in-buffer file cil))))))

(defun selinux-mode--local-type-key ()
  "Return the cache key for the current buffer's type source."
  (if (buffer-file-name)
      (expand-file-name (buffer-file-name))
    :current-buffer))

(defun selinux-mode--local-types-signature ()
  "Return a cheap signature of live policy buffers."
  (let (signature)
    (dolist (buffer (buffer-list))
      (when (buffer-live-p buffer)
        (with-current-buffer buffer
          (when (or (derived-mode-p 'selinux-mode)
                    (selinux-mode-policy-buffer-p))
            (push (list buffer
                        (buffer-chars-modified-tick buffer)
                        (buffer-file-name buffer))
                  signature)))))
    signature))

(defun selinux-mode--local-type-file-token (key)
  "Return a validation token for local type source KEY."
  (if (eq key :current-buffer)
      (list 'buffer (current-buffer)
            (buffer-chars-modified-tick (current-buffer)))
    (let ((buffer (find-buffer-visiting key)))
      (if (and buffer (buffer-live-p buffer) (buffer-modified-p buffer))
          (list 'buffer buffer (buffer-chars-modified-tick buffer))
        (list 'file (selinux-mode--file-fingerprint key))))))

(defun selinux-mode--local-type-parse-key (key)
  "Return type declaration entries for local type source KEY."
  (if (eq key :current-buffer)
      (when (derived-mode-p 'selinux-mode)
        (selinux-mode--declaration-entries-in-buffer nil nil))
    (let ((cil (string= (downcase (or (file-name-extension key) "")) "cil")))
      (selinux-mode--entries-from-file key cil))))

(defun selinux-mode--cache-remove-file (cache file)
  "Remove cached entries for FILE from CACHE."
  (let* ((entries-table (plist-get cache :entries))
         (table (plist-get cache :table))
         (cached (gethash file entries-table))
         (old-entries (cdr cached))
         (entry-file (unless (eq file :current-buffer) file)))
    (dolist (name (delete-dups
                   (mapcar #'selinux-mode-entry-name old-entries)))
      (let ((remaining
             (cl-remove-if
              (lambda (entry)
                (equal (selinux-mode-entry-file entry) entry-file))
              (gethash name table))))
        (if remaining
            (puthash name remaining table)
          (remhash name table))))
    (remhash file entries-table)
    (plist-put cache :revision
               (1+ (or (plist-get cache :revision) 0)))))

(defun selinux-mode--cache-add-file (cache file entries token)
  "Store ENTRIES for FILE with TOKEN in CACHE."
  (let ((entries-table (plist-get cache :entries))
        (table (plist-get cache :table)))
    (puthash file (cons token entries) entries-table)
    (dolist (entry entries)
      (puthash (selinux-mode-entry-name entry)
               (append (gethash (selinux-mode-entry-name entry) table)
                       (list entry))
               table))
    (plist-put cache :revision
               (1+ (or (plist-get cache :revision) 0)))))

(defun selinux-mode--cache-valid-p (cache scope)
  "Return non-nil if CACHE is complete for SCOPE."
  (and cache
       (equal (plist-get cache :scope) scope)
       (listp (plist-get cache :files))
       (hash-table-p (plist-get cache :entries))
       (hash-table-p (plist-get cache :table))))

(defun selinux-mode--cache-external-check-due-p (cache)
  "Return non-nil if CACHE should check for external file changes."
  (let ((interval selinux-mode-external-change-check-interval))
    (and interval
         (or (null (plist-get cache :last-check))
             (>= (- (float-time) (plist-get cache :last-check))
                 interval)))))

(defun selinux-mode--cache-update-files (cache files)
  "Sync CACHE's tracked files to FILES, pruning removed files' entries."
  (let ((old-files (plist-get cache :files)))
    (dolist (file old-files)
      (unless (member file files)
        (selinux-mode--cache-remove-file cache file)))
    (unless (equal old-files files)
      (plist-put cache :files files))))

(defun selinux-mode--refresh-file-cache (cache files parse-fn signature)
  "Validate and update CACHE.
FILES is a function returning the current file list.  PARSE-FN parses
one file key into entries.  SIGNATURE is a cheap live-buffer signature.
Returns CACHE."
  (let ((external-due
         (selinux-mode--cache-external-check-due-p cache))
        (changed nil))
    (when (or (plist-get cache :dirty)
              (not (equal (plist-get cache :signature) signature))
              external-due)
      (when external-due
        (let ((before (plist-get cache :files)))
          (selinux-mode--cache-update-files cache (funcall files))
          (unless (equal before (plist-get cache :files))
            (setq changed t))))
      (dolist (file (plist-get cache :files))
        (let* ((entries-table (plist-get cache :entries))
               (cached (gethash file entries-table))
               (token (selinux-mode--local-type-file-token file)))
          (unless (and cached (equal (car cached) token))
            (setq changed t)
            (when cached
              (selinux-mode--cache-remove-file cache file))
            (let ((entries (funcall parse-fn file)))
              (selinux-mode--cache-add-file cache file entries token)))))
      (plist-put cache :signature signature)
      (plist-put cache :dirty nil)
      (plist-put cache :last-check (float-time))
      (when changed
        (plist-put cache :changed t))))
  cache)

(defun selinux-mode--project-policy-source-files ()
  "Return policy source files for the current project and buffer."
  (let ((files (cl-remove-if-not
                #'selinux-mode--policy-source-file-p
                (selinux-mode--xref-policy-files)))
        (current (selinux-mode--local-type-key)))
    (when (or (and (eq current :current-buffer)
                   (derived-mode-p 'selinux-mode))
              (and (not (eq current :current-buffer))
                   (selinux-mode--policy-source-file-p current)))
      (cl-pushnew current files :test #'equal))
    (delete-dups files)))

(defun selinux-mode--local-types-table ()
  "Return the cached table of project/buffer type entries."
  (let* ((scope (selinux-mode--local-types-scope))
         (signature (selinux-mode--local-types-signature))
         (cache selinux-mode--local-types-cache))
    (unless (selinux-mode--cache-valid-p cache scope)
      (let ((files (selinux-mode--project-policy-source-files)))
        (unless noninteractive
          (message "selinux-mode: indexing types (project: %s)"
                   (or (and scope (or (nth 0 scope) (nth 1 scope)))
                       "(none)")))
        (setq cache
              (list :scope scope
                    :files files
                    :entries (make-hash-table :test #'equal)
                    :table (make-hash-table :test #'equal)
                    :signature nil
                    :dirty t
                    :last-check (float-time)))
        (setq selinux-mode--local-types-cache cache)))
    (let ((current-key (selinux-mode--local-type-key)))
      (when (and (not (member current-key (plist-get cache :files)))
                 (or (not (eq current-key :current-buffer))
                     (derived-mode-p 'selinux-mode)))
        (plist-put cache :files
                   (cons current-key (plist-get cache :files)))))
    (setq cache
          (selinux-mode--refresh-file-cache
           cache #'selinux-mode--project-policy-source-files
           #'selinux-mode--local-type-parse-key signature))
    (setq selinux-mode--local-types-cache cache)
    (plist-get cache :table)))

(defun selinux-mode--refpolicy-declarations-cache-file ()
  "Return the refpolicy declaration cache file path."
  (selinux-mode--cache-file "refpolicy-declarations-cache.json"))

(defun selinux-mode--refpolicy-declarations-cache-payload
    (cache directories)
  "Return a serializable payload for refpolicy declaration CACHE."
  (let (entries tokens)
    (maphash
     (lambda (file pair)
       (let ((token (car pair))
             (file-entries (cdr pair)))
         ;; Buffer-backed tokens cannot be serialized; leave those files
         ;; uncached on disk so they are reparsed later.
         (when (and (consp token)
                    (eq (car token) 'file))
           (push (cons file token) tokens)
           (dolist (entry file-entries)
             (push (list (selinux-mode-entry-name entry)
                         (selinux-mode-entry-kind entry)
                         (selinux-mode-entry-file entry)
                         (selinux-mode-entry-line entry)
                         (selinux-mode-entry-column entry)
                         (selinux-mode-entry-definition entry)
                         (selinux-mode--entry-required-p entry)
                         (selinux-mode--entry-documentation entry))
                   entries)))))
     (plist-get cache :entries))
    (list :version 3
          :directories directories
          :files (plist-get cache :files)
          :tokens (nreverse tokens)
          :entries (nreverse entries))))

(defun selinux-mode--write-refpolicy-declarations-cache (cache directories)
  "Write refpolicy declaration CACHE for DIRECTORIES to disk."
  (let ((file (selinux-mode--refpolicy-declarations-cache-file))
        (payload
         (selinux-mode--refpolicy-declarations-cache-payload
          cache directories)))
    (when (selinux-mode--cache-json-available-p)
      (selinux-mode--write-cache-json-file
       file
       (selinux-mode--cache-json-encode-refpolicy payload)))))

(defun selinux-mode--read-refpolicy-declarations-cache (directories)
  "Read and return the persisted refpolicy declaration cache for DIRECTORIES."
  (let ((file (selinux-mode--refpolicy-declarations-cache-file)))
    (when (file-readable-p file)
      (condition-case nil
          (let* ((object (selinux-mode--read-cache-json-file file))
                 (payload (and object
                               (selinux-mode--cache-json-decode-refpolicy
                                object))))
            (when (selinux-mode--cache-refpolicy-payload-p
                   payload directories)
              (let ((entries-table (make-hash-table :test #'equal))
                    (table (make-hash-table :test #'equal)))
                (dolist (pair (plist-get payload :tokens))
                  (puthash (car pair) (cons (cdr pair) nil)
                           entries-table))
                (dolist (item (plist-get payload :entries))
                  (let* ((entry (selinux-mode-entry-create
                                 :name (nth 0 item)
                                 :kind (nth 1 item)
                                 :file (nth 2 item)
                                 :line (nth 3 item)
                                 :column (nth 4 item)
                                 :definition (nth 5 item)
                                 :required (nth 6 item)
                                 :documentation (nth 7 item)))
                         (cell (gethash (selinux-mode-entry-file entry)
                                        entries-table)))
                    (when cell
                      (setcdr cell (append (cdr cell) (list entry)))
                      (puthash (selinux-mode-entry-name entry)
                               (append
                                (gethash (selinux-mode-entry-name entry)
                                         table)
                                (list entry))
                               table))))
                (list :scope (list 'refpolicy directories)
                      :files (plist-get payload :files)
                      :entries entries-table
                      :table table
                      :signature nil
                      :dirty t
                      :last-check nil
                      :changed nil))))
        (error nil)))))

(defun selinux-mode--cancel-refpolicy-warm ()
  "Cancel an in-progress asynchronous refpolicy cache warm."
  (when (timerp selinux-mode--refpolicy-warm-timer)
    (cancel-timer selinux-mode--refpolicy-warm-timer))
  (setq selinux-mode--refpolicy-warm-timer nil
        selinux-mode--refpolicy-warm-state nil))

(defun selinux-mode--cancel-refpolicy-validation ()
  "Cancel an in-progress incremental refpolicy cache validation."
  (let ((changed (plist-get selinux-mode--refpolicy-validate-state
                            :changed)))
    (when (timerp selinux-mode--refpolicy-validate-timer)
      (cancel-timer selinux-mode--refpolicy-validate-timer))
    (setq selinux-mode--refpolicy-validate-timer nil
          selinux-mode--refpolicy-validate-state nil)
    (when changed
      (selinux-mode--refresh-source-policy-info))))

(defun selinux-mode--refpolicy-validation-due-p (cache)
  "Return non-nil if CACHE needs token validation."
  (and cache
       (or (plist-get cache :dirty)
           (not (equal (plist-get cache :signature)
                       (selinux-mode--local-types-signature)))
           (selinux-mode--cache-external-check-due-p cache))))

(defun selinux-mode--start-refpolicy-validation (directories cache)
  "Start incremental token validation of CACHE for DIRECTORIES."
  (when (and cache
             (selinux-mode--cache-valid-p
              cache (list 'refpolicy directories)))
    (when (timerp selinux-mode--refpolicy-validate-timer)
      (cancel-timer selinux-mode--refpolicy-validate-timer))
    (setq selinux-mode--refpolicy-validate-state
          (list :directories directories
                :cache cache
                :remaining nil
                :files-synced nil
                :signature (selinux-mode--local-types-signature)
                :changed nil))
    (setq selinux-mode--refpolicy-validate-timer
          (run-with-idle-timer
           0.01 nil #'selinux-mode--refpolicy-validate-step))))

(defun selinux-mode--refpolicy-validate-step ()
  "Advance incremental refpolicy cache validation within the idle budget."
  (setq selinux-mode--refpolicy-validate-timer nil)
  (let ((state selinux-mode--refpolicy-validate-state))
    (when state
      (let* ((directories (plist-get state :directories))
             (cache (plist-get state :cache)))
        (if (or (not (equal directories
                            (selinux-mode--refpolicy-directories)))
                (not (eq cache selinux-mode--refpolicy-types-cache)))
            (selinux-mode--cancel-refpolicy-validation)
          (let ((start (float-time))
                (processed 0)
                (changed (plist-get state :changed)))
            (unless (plist-get state :files-synced)
              (let* ((files
                      (cl-remove-if-not
                       #'selinux-mode--policy-source-file-p
                       (selinux-mode--refpolicy-policy-files)))
                     (before (plist-get cache :files)))
                (selinux-mode--cache-update-files cache files)
                (unless (equal before files)
                  (setq changed t))
                (plist-put state :files files)
                (plist-put state :remaining files)
                (plist-put state :files-synced t)))
            (let ((remaining (plist-get state :remaining)))
              (while (and remaining
                          (or (= processed 0)
                              (< (- (float-time) start)
                                 selinux-mode--background-step-budget))
                          (eq selinux-mode--refpolicy-validate-state
                              state))
                (let* ((file (pop remaining))
                       (entries-table (plist-get cache :entries))
                       (cached (gethash file entries-table))
                       (token (selinux-mode--local-type-file-token file)))
                  (setq processed (1+ processed))
                  (unless (and cached (equal (car cached) token))
                    (setq changed t)
                    (when cached
                      (selinux-mode--cache-remove-file cache file))
                    (let ((entries
                           (selinux-mode--local-type-parse-key file)))
                      (selinux-mode--cache-add-file
                       cache file entries token))))
                (plist-put state :remaining remaining)
                (plist-put state :changed changed))
              (if remaining
                  (setq selinux-mode--refpolicy-validate-timer
                        (run-with-idle-timer
                         0.01 nil
                         #'selinux-mode--refpolicy-validate-step))
                (plist-put cache :signature
                           (selinux-mode--local-types-signature))
                (plist-put cache :dirty nil)
                (plist-put cache :last-check (float-time))
                (plist-put cache :changed nil)
                (when changed
                  (selinux-mode--write-refpolicy-declarations-cache
                   cache directories))
                (when changed
                  (selinux-mode--refresh-source-policy-info))
                (setq selinux-mode--refpolicy-validate-state nil
                      selinux-mode--refpolicy-validate-timer nil)))))))))

(defun selinux-mode--warm-refpolicy-declarations-async ()
  "Warm the refpolicy declaration cache in the background when idle."
  (when (and (not noninteractive)
             (not selinux-mode--refpolicy-warm-state)
             (not selinux-mode--refpolicy-validate-state))
    (let* ((directories (selinux-mode--refpolicy-directories))
           (scope (list 'refpolicy directories))
           (cache selinux-mode--refpolicy-types-cache))
      (when (and (cl-some #'file-directory-p directories)
                 (not (and (selinux-mode--cache-valid-p cache scope)
                           (not (plist-get cache :dirty))
                           (equal (plist-get cache :signature)
                                  (selinux-mode--local-types-signature)))))
        (setq selinux-mode--refpolicy-warm-state
              (list :directories directories :mode 'start))
        (setq selinux-mode--refpolicy-warm-timer
              (run-with-idle-timer
               0.25 nil #'selinux-mode--warm-refpolicy-declarations-step))))))

(defun selinux-mode--refresh-refpolicy-idle ()
  "Validate and refresh the refpolicy cache during idle time."
  (setq selinux-mode--refpolicy-check-timer nil)
  (let* ((cache selinux-mode--refpolicy-types-cache)
         (directories (selinux-mode--refpolicy-directories)))
    (when (and cache
               (selinux-mode--cache-valid-p
                cache (list 'refpolicy directories))
               (not selinux-mode--refpolicy-warm-state)
               (not selinux-mode--refpolicy-validate-state)
               (selinux-mode--refpolicy-validation-due-p cache))
      (selinux-mode--start-refpolicy-validation directories cache))))

(defun selinux-mode--schedule-refpolicy-refresh ()
  "Schedule an idle external-change check of the refpolicy cache."
  (when (and (not noninteractive)
             selinux-mode--refpolicy-types-cache
             (not selinux-mode--refpolicy-warm-state)
             (not selinux-mode--refpolicy-validate-state)
             (not (timerp selinux-mode--refpolicy-check-timer))
             (selinux-mode--refpolicy-validation-due-p
              selinux-mode--refpolicy-types-cache))
    (setq selinux-mode--refpolicy-check-timer
          (run-with-idle-timer
           0.5 nil #'selinux-mode--refresh-refpolicy-idle))))

(defun selinux-mode--warm-completion-candidates ()
  "Precompute completion candidate lists for the current SELinux buffer."
  (setq selinux-mode--completion-warm-timer nil)
  (cond
   ((and (not noninteractive)
         (or selinux-mode--refpolicy-warm-state
             selinux-mode--refpolicy-validate-state))
    (setq selinux-mode--completion-warm-timer
          (run-with-idle-timer
           0.5 nil #'selinux-mode--warm-completion-candidates)))
   ((not noninteractive)
    (when (derived-mode-p 'selinux-mode)
      (let* ((scope (selinux-mode--local-types-scope))
             (local-cache selinux-mode--local-types-cache)
             (directories (selinux-mode--refpolicy-directories))
             (ref-scope (list 'refpolicy directories))
             (ref-cache selinux-mode--refpolicy-types-cache))
        ;; Only warm lists when the caches are already built; never trigger
        ;; synchronous project/refpolicy scans from an idle timer.
        (when (and (not selinux-mode--index-loading)
                   (not selinux-mode--index-build-state)
                   (selinux-mode--cache-valid-p local-cache scope)
                   (not (plist-get local-cache :dirty))
                   (equal (plist-get local-cache :signature)
                          (selinux-mode--local-types-signature))
                   (selinux-mode--cache-valid-p ref-cache ref-scope)
                   (not (plist-get ref-cache :dirty))
                   (not (selinux-mode--class-context-p)))
          (dolist (kind '("type" "interface" "macro" "boolean"
                          "class" "permission" "attribute" "role"
                          "user" "perms" "class-set"))
            (ignore-errors
              (selinux-mode--completion-candidate-names kind)))))))))

(defun selinux-mode--warm-completion-candidates-async ()
  "Schedule async precomputation of completion candidate lists."
  (when (and (not noninteractive)
             (not (timerp selinux-mode--completion-warm-timer)))
    (setq selinux-mode--completion-warm-timer
          (run-with-idle-timer
           0.5 nil #'selinux-mode--warm-completion-candidates))))

(defun selinux-mode--warm-refpolicy-declarations-step ()
  "Advance the asynchronous refpolicy cache warm."
  (setq selinux-mode--refpolicy-warm-timer nil)
  (let ((state selinux-mode--refpolicy-warm-state))
    (when state
      (let ((directories (plist-get state :directories))
            (mode (plist-get state :mode)))
        (if (not (equal directories (selinux-mode--refpolicy-directories)))
            (selinux-mode--cancel-refpolicy-warm)
          (cond
           ((eq mode 'start)
            (let ((persisted
                   (selinux-mode--read-refpolicy-declarations-cache
                    directories)))
              (if persisted
                  (progn
                    (setq selinux-mode--refpolicy-types-cache persisted)
                    (selinux-mode--refresh-source-policy-info)
                    (plist-put state :mode 'validate)
                    (setq selinux-mode--refpolicy-warm-timer
                          (run-with-idle-timer
                           0.01 nil
                           #'selinux-mode--warm-refpolicy-declarations-step)))
                (let* ((files
                        (cl-remove-if-not
                         #'selinux-mode--policy-source-file-p
                         (selinux-mode--refpolicy-policy-files)))
                       (cache
                        (list :scope (list 'refpolicy directories)
                              :files files
                              :entries (make-hash-table :test #'equal)
                              :table (make-hash-table :test #'equal)
                              :signature nil
                              :dirty t
                              :last-check nil
                              :changed nil)))
                  (setq selinux-mode--refpolicy-types-cache cache)
                  (plist-put state :mode 'build)
                  (plist-put state :cache cache)
                  (plist-put state :remaining files)
                  (setq selinux-mode--refpolicy-warm-timer
                        (run-with-idle-timer
                         0.01 nil
                         #'selinux-mode--warm-refpolicy-declarations-step))))))
           ((eq mode 'validate)
            (let ((cache selinux-mode--refpolicy-types-cache))
              (selinux-mode--cancel-refpolicy-warm)
              (when cache
                (selinux-mode--start-refpolicy-validation
                 directories cache))))
           ((eq mode 'build)
            (let* ((cache (plist-get state :cache))
                   (remaining (plist-get state :remaining))
                   (start (float-time)))
              (while (and remaining
                          (< (- (float-time) start) 0.015)
                          (eq selinux-mode--refpolicy-warm-state state))
                (let* ((file (pop remaining))
                       (token (selinux-mode--local-type-file-token file))
                       (entries (selinux-mode--local-type-parse-key file)))
                  (selinux-mode--cache-add-file cache file entries token)))
              (if remaining
                  (progn
                    (plist-put state :remaining remaining)
                    (setq selinux-mode--refpolicy-warm-timer
                          (run-with-idle-timer
                           0.01 nil
                           #'selinux-mode--warm-refpolicy-declarations-step)))
                (plist-put cache :signature
                           (selinux-mode--local-types-signature))
                (plist-put cache :dirty nil)
                (plist-put cache :last-check (float-time))
                (plist-put cache :changed t)
                (selinux-mode--write-refpolicy-declarations-cache
                 cache directories)
                (plist-put cache :changed nil)
                (setq selinux-mode--refpolicy-types-cache cache
                      selinux-mode--refpolicy-warm-state nil
                      selinux-mode--refpolicy-warm-timer nil)
                (selinux-mode--refresh-source-policy-info))))))))))

(defun selinux-mode--refpolicy-types-table ()
  "Return the cached table of refpolicy type entries."
  (let* ((directories (selinux-mode--refpolicy-directories))
         (scope (list 'refpolicy directories))
         (signature (selinux-mode--local-types-signature))
         (cache selinux-mode--refpolicy-types-cache)
         (updated nil)
         (files-fn
          (lambda ()
            (cl-remove-if-not #'selinux-mode--policy-source-file-p
                              (selinux-mode--refpolicy-policy-files)))))
    (when selinux-mode--refpolicy-warm-state
      (selinux-mode--cancel-refpolicy-warm))
    (when selinux-mode--refpolicy-validate-state
      (selinux-mode--cancel-refpolicy-validation))
    (unless (selinux-mode--cache-valid-p cache scope)
      (let ((persisted
             (selinux-mode--read-refpolicy-declarations-cache directories)))
        (if persisted
            (setq cache persisted
                  updated t
                  selinux-mode--refpolicy-types-cache cache)
          (let ((files (funcall files-fn)))
            (unless noninteractive
              (message "selinux-mode: indexing types (refpolicy: %s)"
                       (selinux-mode--format-source-directories directories)))
            (setq cache
                  (list :scope scope
                        :files files
                        :entries (make-hash-table :test #'equal)
                        :table (make-hash-table :test #'equal)
                        :signature nil
                        :dirty t
                        :last-check (float-time)))
            (setq updated t)
            (setq selinux-mode--refpolicy-types-cache cache)))))
    (setq cache
          (selinux-mode--refresh-file-cache
           cache files-fn #'selinux-mode--local-type-parse-key signature))
    (let ((changed (plist-get cache :changed)))
      (when changed
        (selinux-mode--write-refpolicy-declarations-cache cache directories)
        (plist-put cache :changed nil))
      (setq selinux-mode--refpolicy-types-cache cache)
      (when (or updated changed)
        (selinux-mode--refresh-source-policy-info)))
    (plist-get cache :table)))

(defun selinux-mode--fc-regex-entries-in-buffer (file)
  "Return type-to-path-regex entries in the current buffer for FILE."
  (save-excursion
    (goto-char (point-min))
    (let ((line-number 0)
          entries)
      (while (not (eobp))
        (setq line-number (1+ line-number))
        (let ((line (buffer-substring-no-properties
                     (line-beginning-position) (line-end-position))))
          (unless (string-match-p "\\`[ \t]*[#;]" line)
            (when (string-match "\\`[ \t]*\\([^ \t]+\\)" line)
              (let ((path-regexp (match-string 1 line))
                    (position 0))
                (while (string-match
                        (concat "\\_<[A-Za-z_][A-Za-z0-9_]*:"
                                "[A-Za-z_][A-Za-z0-9_]*:"
                                "\\([A-Za-z_][A-Za-z0-9_]*\\)\\_>")
                        line position)
                  (push (selinux-mode-entry-create
                         :name (match-string 1 line)
                         :kind "fc"
                         :file file
                         :line line-number
                         :column (match-beginning 1)
                         :definition path-regexp)
                        entries)
                  (setq position (match-end 0)))))))
        (forward-line 1))
      (nreverse entries))))

(defun selinux-mode--fc-regex-parse-file (file)
  "Return `.fc' path regex entries for FILE using its live buffer if any."
  (let ((buffer (and file (find-buffer-visiting file))))
    (if (and buffer (buffer-live-p buffer) (buffer-modified-p buffer))
        (with-current-buffer buffer
          (selinux-mode--fc-regex-entries-in-buffer file))
      (when (and file (file-readable-p file))
        (with-temp-buffer
          (insert-file-contents file)
          (selinux-mode--fc-regex-entries-in-buffer file))))))

(defun selinux-mode--project-fc-regex-files ()
  "Return `.fc' files for the current project and buffer."
  (let ((files (cl-remove-if-not
                #'selinux-mode--fc-file-p
                (selinux-mode--xref-policy-files)))
        (current (selinux-mode--local-type-key)))
    (when (and (not (eq current :current-buffer))
               (selinux-mode--fc-file-p current))
      (cl-pushnew current files :test #'equal))
    (delete-dups files)))

(defun selinux-mode--shared-fc-regex-files ()
  "Return refpolicy `.fc' files and installed context files."
  (delete-dups
   (append
    (cl-remove-if-not #'selinux-mode--fc-file-p
                      (selinux-mode--refpolicy-policy-files))
    (selinux-mode--installed-context-files))))

(defun selinux-mode--fc-regex-table ()
  "Return the cached table mapping type names to project `.fc' path regexes."
  (let* ((scope (selinux-mode--local-types-scope))
         (signature (selinux-mode--local-types-signature))
         (cache selinux-mode--fc-regex-cache))
    (unless (selinux-mode--cache-valid-p cache scope)
      (let ((files (selinux-mode--project-fc-regex-files)))
        (unless noninteractive
          (message "selinux-mode: indexing file contexts (project: %s)"
                   (or (and scope (or (nth 0 scope) (nth 1 scope)))
                       "(none)")))
        (setq cache
              (list :scope scope
                    :files files
                    :entries (make-hash-table :test #'equal)
                    :table (make-hash-table :test #'equal)
                    :signature nil
                    :dirty t
                    :last-check (float-time)))
        (setq selinux-mode--fc-regex-cache cache)))
    (let ((current (selinux-mode--local-type-key)))
      (when (and (not (eq current :current-buffer))
                 (selinux-mode--fc-file-p current)
                 (not (member current (plist-get cache :files))))
        (plist-put cache :files
                   (cons current (plist-get cache :files)))))
    (setq cache
          (selinux-mode--refresh-file-cache
           cache #'selinux-mode--project-fc-regex-files
           #'selinux-mode--fc-regex-parse-file signature))
    (setq selinux-mode--fc-regex-cache cache)
    (plist-get cache :table)))

(defun selinux-mode--shared-fc-regex-table ()
  "Return cached refpolicy/installed `.fc' path regex entries."
  (let* ((directories (selinux-mode--refpolicy-directories))
         (installed-files (selinux-mode--installed-context-files))
         (scope (list 'shared-fc directories installed-files))
         (signature (selinux-mode--local-types-signature))
         (cache selinux-mode--shared-fc-regex-cache))
    (unless (selinux-mode--cache-valid-p cache scope)
      (let ((files (selinux-mode--shared-fc-regex-files)))
        (unless noninteractive
          (message "selinux-mode: indexing file contexts (refpolicy: %s; installed: %s)"
                   (selinux-mode--format-source-directories directories)
                   (selinux-mode--format-source-directories
                    (selinux-mode--installed-context-directories))))
        (setq cache
              (list :scope scope
                    :files files
                    :entries (make-hash-table :test #'equal)
                    :table (make-hash-table :test #'equal)
                    :signature nil
                    :dirty t
                    :last-check (float-time)))
        (setq selinux-mode--shared-fc-regex-cache cache)))
    (setq cache
          (selinux-mode--refresh-file-cache
           cache #'selinux-mode--shared-fc-regex-files
           #'selinux-mode--fc-regex-parse-file signature))
    (setq selinux-mode--shared-fc-regex-cache cache)
    (plist-get cache :table)))

(defun selinux-mode--local-type-fc-regexes (name)
  "Return sorted unique `.fc' path regexes matching type NAME."
  (let ((entries
         (append (gethash name (selinux-mode--fc-regex-table))
                 (gethash name (selinux-mode--shared-fc-regex-table)))))
    (sort (delete-dups
           (delq nil (mapcar #'selinux-mode-entry-definition entries)))
          #'string<)))

(defun selinux-mode--local-type-table-fast ()
  "Return the current project type table, validating only if needed."
  (let* ((scope (selinux-mode--local-types-scope))
         (cache selinux-mode--local-types-cache))
    (if (and (selinux-mode--cache-valid-p cache scope)
             (not (plist-get cache :dirty)))
        (plist-get cache :table)
      (selinux-mode--local-types-table))))

(defun selinux-mode--local-types-refresh-live-buffers (cache)
  "Update CACHE entries for modified live SELinux policy buffers."
  (when (and cache
             (hash-table-p (plist-get cache :entries))
             (hash-table-p (plist-get cache :table)))
    (let ((files (plist-get cache :files))
          (scope (plist-get cache :scope)))
      (dolist (buffer (buffer-list))
        (when (buffer-live-p buffer)
          (with-current-buffer buffer
            (when (and (derived-mode-p 'selinux-mode)
                       (buffer-modified-p))
              (let* ((file (and buffer-file-name
                                (expand-file-name buffer-file-name)))
                     (key (or file :current-buffer)))
                (when (or (member key files)
                          (and file
                               (selinux-mode--policy-source-file-p file)
                               (equal scope (selinux-mode--local-types-scope))))
                  (let* ((entries-table (plist-get cache :entries))
                         (cached (gethash key entries-table))
                         (token (selinux-mode--local-type-file-token key)))
                    (unless (and cached (equal (car cached) token))
                      (let* ((old-entries (cdr cached))
                             (old-signature
                              (sort
                               (mapcar
                                (lambda (entry)
                                  (concat (selinux-mode-entry-name entry)
                                          "\0"
                                          (selinux-mode-entry-kind entry)))
                                old-entries)
                               #'string<))
                             (revision (plist-get cache :revision))
                             (entries (selinux-mode--local-type-parse-key
                                       key))
                             (new-signature
                              (sort
                               (mapcar
                                (lambda (entry)
                                  (concat (selinux-mode-entry-name entry)
                                          "\0"
                                          (selinux-mode-entry-kind entry)))
                                entries)
                               #'string<)))
                        (when cached
                          (selinux-mode--cache-remove-file cache key))
                        (selinux-mode--cache-add-file
                         cache key entries token)
                        (unless (member key (plist-get cache :files))
                          (plist-put cache :files
                                     (cons key (plist-get cache :files))))
                        (when (equal old-signature new-signature)
                          (plist-put cache :revision revision))))))))))))))

(defun selinux-mode--local-type-table-for-completion ()
  "Return the local type table, refreshing modified live buffers."
  (let* ((scope (selinux-mode--local-types-scope))
         (cache selinux-mode--local-types-cache))
    (if (and (selinux-mode--cache-valid-p cache scope)
             (not (plist-get cache :dirty)))
        (progn
          (selinux-mode--local-types-refresh-live-buffers cache)
          (plist-get cache :table))
      (selinux-mode--local-types-table))))

(defun selinux-mode--refpolicy-type-table-fast ()
  "Return the current refpolicy type table, validating only if needed."
  (let* ((dirs (selinux-mode--refpolicy-directories))
         (scope (list 'refpolicy dirs))
         (cache selinux-mode--refpolicy-types-cache))
    (if (and (selinux-mode--cache-valid-p cache scope)
             (not (plist-get cache :dirty)))
        (plist-get cache :table)
      (selinux-mode--refpolicy-types-table))))

(defun selinux-mode--local-declaration-entries (name kind)
  "Return project/refpolicy entries named NAME of KIND."
  (let ((project (gethash name (selinux-mode--local-type-table-fast)))
        (refpolicy (gethash name (selinux-mode--refpolicy-type-table-fast))))
    (cl-remove-if-not (lambda (entry)
                        (equal (selinux-mode-entry-kind entry) kind))
                      (append project refpolicy))))

(defun selinux-mode--local-declaration-entry (name kind)
  "Return preferred project/refpolicy entry named NAME of KIND."
  (let* ((entries (selinux-mode--local-declaration-entries name kind))
         (entries (or (cl-remove-if #'selinux-mode--entry-required-p entries)
                      entries))
         (current-file (and (buffer-file-name)
                            (expand-file-name (buffer-file-name)))))
    (or (cl-find-if
         (lambda (entry)
           (equal (selinux-mode-entry-file entry) current-file))
         entries)
        (car entries))))

(defun selinux-mode--local-type-entries (name)
  "Return all project/refpolicy type entries named NAME."
  (selinux-mode--local-declaration-entries name "type"))

(defun selinux-mode--local-type-entry (name)
  "Return the first project/refpolicy type entry named NAME, or nil."
  (selinux-mode--local-declaration-entry name "type"))

(defun selinux-mode--local-boolean-entry (name)
  "Return the first project/refpolicy boolean entry named NAME, or nil."
  (selinux-mode--local-declaration-entry name "boolean"))

(defun selinux-mode--local-type-declaration (name)
  "Return the actual declaration entry for type NAME, ignoring requires."
  (let* ((project (selinux-mode--local-types-table))
         (refpolicy (selinux-mode--refpolicy-types-table))
         (entries (append (gethash name project)
                          (gethash name refpolicy)))
         (entries (cl-remove-if-not
                   (lambda (entry)
                     (equal (selinux-mode-entry-kind entry) "type"))
                   entries))
         (entries (cl-remove-if #'selinux-mode--entry-required-p entries))
         (current-file (and (buffer-file-name)
                            (expand-file-name (buffer-file-name)))))
    (or (cl-find-if
         (lambda (entry)
           (equal (selinux-mode-entry-file entry) current-file))
         entries)
        (car entries))))

(defun selinux-mode--local-declaration-names (kind &optional fast-refpolicy)
  "Return project/buffer/refpolicy declaration names of KIND.
When FAST-REFPOLICY is non-nil, use the already-loaded refpolicy table
without a synchronous external-change check."
  (let (names)
    (dolist (table (list (selinux-mode--local-types-table)
                         (if fast-refpolicy
                             (selinux-mode--refpolicy-type-table-fast)
                           (selinux-mode--refpolicy-types-table))))
      (maphash
       (lambda (name entries)
         (when (cl-some (lambda (entry)
                          (equal (selinux-mode-entry-kind entry) kind))
                        entries)
           (push name names)))
       table))
    (delete-dups names)))

(defun selinux-mode--declaration-names-from-tables (kind tables)
  "Return declaration names of KIND from TABLES."
  (let (names)
    (dolist (table tables)
      (when table
        (maphash
         (lambda (name entries)
           (when (cl-some (lambda (entry)
                            (equal (selinux-mode-entry-kind entry) kind))
                          entries)
             (push name names)))
         table)))
    (delete-dups names)))

(defun selinux-mode--local-type-names (&optional fast-refpolicy)
  "Return project/buffer/refpolicy type names."
  (selinux-mode--local-declaration-names "type" fast-refpolicy))

(defun selinux-mode--local-boolean-names (&optional fast-refpolicy)
  "Return project/buffer/refpolicy boolean names."
  (selinux-mode--local-declaration-names "boolean" fast-refpolicy))

(defun selinux-mode--completion-entry (name)
  "Return the preferred definition entry for completion candidate NAME."
  (let ((entries (selinux-mode-interface-entries name)))
    (or (cl-find-if (lambda (entry)
                      (not (equal (selinux-mode-entry-kind entry) "type")))
                    entries)
        (let* ((project (selinux-mode--local-type-table-fast))
               (refpolicy
                (selinux-mode--refpolicy-type-table-fast))
               (local (append (gethash name project)
                              (gethash name refpolicy)))
               (local (or (cl-remove-if #'selinux-mode--entry-required-p
                                        local)
                          local))
               (current-file (and (buffer-file-name)
                                  (expand-file-name
                                   (buffer-file-name)))))
          (or (cl-find-if
               (lambda (entry)
                 (equal (selinux-mode-entry-file entry) current-file))
               local)
              (car local)))
        (car entries))))

(defun selinux-mode--cache-invalidate-file (cache file &optional add-file)
  "Invalidate FILE in CACHE.
When ADD-FILE is non-nil, add FILE to the cache file list if missing."
  (when cache
    (when (hash-table-p (plist-get cache :entries))
      (selinux-mode--cache-remove-file cache file))
    (plist-put cache :dirty t)
    (when (and add-file
               (not (member file (plist-get cache :files))))
      (plist-put cache :files (cons file (plist-get cache :files))))))

(defun selinux-mode--invalidate-local-types ()
  "Invalidate cached type entries for the current buffer."
  (let* ((file (and (buffer-file-name)
                    (expand-file-name (buffer-file-name))))
         (key (or file :current-buffer))
         (scope (selinux-mode--local-types-scope)))
    (when selinux-mode--local-types-cache
      (let ((cache selinux-mode--local-types-cache))
        (when (and (equal (plist-get cache :scope) scope)
                   (or (null file)
                       (selinux-mode--policy-source-file-p file)
                       (member file (plist-get cache :files))))
          (selinux-mode--cache-invalidate-file cache key file)
          (setq selinux-mode--local-types-cache cache))))
    (when (and file
               selinux-mode--refpolicy-types-cache
               (selinux-mode--policy-source-file-p file))
      (when selinux-mode--refpolicy-warm-state
        (selinux-mode--cancel-refpolicy-warm))
      (when selinux-mode--refpolicy-validate-state
        (selinux-mode--cancel-refpolicy-validation))
      (let* ((cache selinux-mode--refpolicy-types-cache)
             (directories (selinux-mode--refpolicy-directories)))
        (when (or (member file (plist-get cache :files))
                  (cl-some (lambda (directory)
                             (string-prefix-p
                              (file-name-as-directory directory) file))
                           directories))
          (selinux-mode--cache-invalidate-file cache file t)
          (setq selinux-mode--refpolicy-types-cache cache))))))

(defun selinux-mode--invalidate-fc-regex-cache ()
  "Invalidate cached `.fc' regexes for the current buffer's file."
  (let* ((file (and (buffer-file-name)
                    (expand-file-name (buffer-file-name)))))
    (when (and file
               selinux-mode--fc-regex-cache
               (selinux-mode--fc-file-p file))
      (let* ((cache selinux-mode--fc-regex-cache)
             (scope (selinux-mode--local-types-scope)))
        (when (or (equal (plist-get cache :scope) scope)
                  (member file (plist-get cache :files)))
          (selinux-mode--cache-invalidate-file cache file t)
          (setq selinux-mode--fc-regex-cache cache))))
    (when (and file selinux-mode--shared-fc-regex-cache)
      (let* ((cache selinux-mode--shared-fc-regex-cache)
             (directories (selinux-mode--refpolicy-directories)))
        (when (or (member file (plist-get cache :files))
                  (and (selinux-mode--fc-file-p file)
                       (cl-some (lambda (directory)
                                  (string-prefix-p
                                   (file-name-as-directory directory) file))
                                directories)))
          (selinux-mode--cache-invalidate-file cache file t)
          (setq selinux-mode--shared-fc-regex-cache cache))))))

(defun selinux-mode--entry-relative-file (file)
  "Return FILE relative to the include directory, or its basename."
  (let ((base (cl-find-if
               (lambda (directory)
                 (string-prefix-p
                  (file-name-as-directory directory) file))
               (selinux-mode--include-directories))))
    (if base
        (substring file (length (file-name-as-directory base)))
      (file-name-nondirectory file))))

(defun selinux-mode--capf-annotation (candidate &optional kind)
  "Return a short location annotation for CANDIDATE.
When KIND is non-nil, only annotate with an entry of that kind."
  (let* ((effective-kind (or kind
                             (selinux-mode--candidate-kind candidate)))
         (entry (selinux-mode--completion-entry candidate))
         (entry (and entry
                     (equal (selinux-mode-entry-kind entry) effective-kind)
                     entry))
         (file (and entry (selinux-mode-entry-file entry))))
    (when file
      (format "  %s:%d"
              (selinux-mode--entry-relative-file file)
              (selinux-mode-entry-line entry)))))

(defun selinux-mode--candidate-kind (candidate &optional kind)
  "Return the completion kind for CANDIDATE.
When KIND is non-nil, use it directly.  Otherwise prefer non-type
definition entries, then policy-info kinds, then type entries."
  (or kind
      (let ((entry (selinux-mode--completion-entry candidate)))
        (cond
         ((and entry
               (not (member (selinux-mode-entry-kind entry)
                            '("type" "fc"))))
          (selinux-mode-entry-kind entry))
         ((let ((kinds (selinux-mode--policy-info-kinds candidate)))
            (cond
             ((null kinds) nil)
             ((cdr kinds)
              (if (selinux-mode--permission-context-class)
                  (or (car (member "permission" kinds))
                      (car kinds))
                (or (car (cl-remove "permission" kinds :test #'equal))
                    (car kinds))))
             (t (car kinds)))))
         (entry (selinux-mode-entry-kind entry))
         (t "macro")))))

(defun selinux-mode--capf-affixation (candidates &optional kind)
  "Prepend kind prefixes to CANDIDATES for completion display.
When KIND is non-nil, label every candidate as KIND."
  (mapcar
   (lambda (candidate)
     (let* ((actual-kind (selinux-mode--candidate-kind candidate kind))
            (prefix (or (cdr (assoc actual-kind
                                    selinux-mode-kind-prefixes))
                        (concat actual-kind ":"))))
       (list candidate (concat prefix " ") "")))
   candidates))

(defconst selinux-mode--permission-rule-keywords
  "allow\\|allowxperm\\|auditallow\\|auditallowxperm\\|dontaudit\\|dontauditxperm\\|neverallow\\|neverallowxperm"
  "Rule keywords followed by permission lists.")

(defun selinux-mode--enclosing-brace-line ()
  "Return the innermost unclosed `{' line before point, or nil."
  (save-excursion
    (let ((depth 0)
          (origin-line (line-beginning-position))
          (done nil)
          result)
      (while (and (not done) (>= (point) (point-min)))
        (let* ((bol (line-beginning-position))
               (end (if (= bol origin-line) (point) (line-end-position)))
               (text (buffer-substring-no-properties bol end))
               (comment (string-match "#" text))
               (code (if comment (substring text 0 comment) text))
               (index (length code)))
          (while (> index 0)
            (setq index (1- index))
            (let ((char (aref code index)))
              (cond
               ((= char ?\})
                (setq depth (1+ depth)))
               ((= char ?\{)
                (if (> depth 0)
                    (setq depth (1- depth))
                  (setq result
                        (buffer-substring-no-properties
                         bol (line-end-position))
                        done t))))))
          (unless done
            (if (<= bol (point-min))
                (setq done t)
              (forward-line -1)))))
      result)))

(defconst selinux-mode--class-context-rule-keywords
  (concat selinux-mode--permission-rule-keywords
          "\\|type_transition\\|type_change\\|type_member\\|range_transition")
  "Rule keywords whose target type is followed by `:class'.")

(defun selinux-mode--class-context-p ()
  "Return non-nil when point is in the class of a `target:class' rule."
  (save-excursion
    (let* ((line-start (line-beginning-position))
           (line (buffer-substring-no-properties
                  line-start (line-end-position)))
           (point-offset (- (point) line-start)))
      (unless (string-match-p "\\`[ \t]*[#;]" line)
        (when (string-match-p
               (concat "\\`[ \t]*\\("
                       selinux-mode--class-context-rule-keywords
                       "\\)\\_>")
               line)
          (let ((colon (string-match ":" line)))
            (when (and colon (< colon point-offset))
              (let* ((after (substring line (1+ colon) point-offset))
                     (token (string-trim-left after)))
                ;; Either nothing has been typed yet, or the point is inside
                ;; a single class token / kind-prefixed class token.
                (string-match-p "\\`[A-Za-z0-9_:]*\\'" token)))))))))

(defun selinux-mode--class-set-names ()
  "Return all known class-set names."
  (cl-remove-if-not
   (lambda (name)
     (let ((entry (selinux-mode-interface-entry name)))
       (and entry
            (equal (selinux-mode-entry-kind entry) "class-set"))))
   (selinux-mode-interface-names)))

(defun selinux-mode--permission-context-class ()
  "Return class for permission completion context, t if unrestricted, or nil."
  (unless (selinux-mode--class-context-p)
  (save-excursion
    (let* ((line (buffer-substring-no-properties
                  (line-beginning-position) (point)))
           (comment (string-match "[#;]" line))
           (code (if comment (substring line 0 comment) line))
           (rule-re
            (concat "\\`[ \t]*\\("
                    selinux-mode--permission-rule-keywords
                    "\\)\\_>"))
           (class-re
            ":[ \t]*\\([A-Za-z_][A-Za-z0-9_]*\\)\\([ \t]\\|{\\|\\'\\)"))
      (unless (string-match-p "\\`[ \t]*[#;]" line)
        (cond
         ;; Allow-like rule after target:class on the current line.
         ((and (string-match-p rule-re code)
               (string-match class-re code))
          (match-string 1 code))
         (t
          (when-let* ((open-line
                       (selinux-mode--enclosing-brace-line)))
            (let ((open-comment (string-match "#" open-line))
                  (open-code open-line))
              (when open-comment
                (setq open-code (substring open-line 0 open-comment)))
              (cond
               ((and (string-match-p rule-re open-code)
                     (string-match class-re open-code))
                (match-string 1 open-code))
               ((string-match-p
                 (concat "\\`[ \t]*\\(class\\|common\\)[ \t]+"
                         "[A-Za-z_][A-Za-z0-9_]*[ \t]*{")
                 open-code)
                (if (string-match-p "\\`[ \t]*class[ \t]" open-code)
                    (progn
                      (string-match
                       "\\`[ \t]*class[ \t]+\\([A-Za-z_][A-Za-z0-9_]*\\)"
                       open-code)
                      (match-string 1 open-code))
                  t))
               ((string-match-p
                 (concat "\\_<\\(" selinux-mode--permission-rule-keywords
                         "\\|class\\|common\\)\\_>")
                 open-code)
                t)
               (t nil)))))))))))

(defun selinux-mode--permission-context-p ()
  "Return non-nil when point is in a policy permission position."
  (not (null (selinux-mode--permission-context-class))))

(defun selinux-mode--permission-names-for-class (class)
  "Return policy permissions supported by object CLASS."
  (cl-remove-if-not
   (lambda (name)
     (member class (selinux-mode--permission-classes name)))
   (selinux-mode--policy-info-names "permission")))

(defun selinux-mode--permission-set-names ()
  "Return all known permission set names."
  (sort
   (delete-dups
    (append
     (cl-remove-if-not
      (lambda (name)
        (let ((entry (selinux-mode-interface-entry name)))
          (and entry
               (equal (selinux-mode-entry-kind entry) "perms"))))
      (selinux-mode-interface-names))
     (selinux-mode--declaration-names-from-tables
      "perms"
      (list (selinux-mode--local-type-table-fast)
            (selinux-mode--refpolicy-type-table-fast)))))
   #'string<))

(defun selinux-mode--permission-set-permissions (name &optional seen)
  "Return primitive permissions expanded from permission set NAME.
SEEN tracks visited set names to avoid recursive cycles."
  (let ((seen (cons name (or seen nil))))
    (when-let* ((entry (selinux-mode-interface-entry name))
                (definition (selinux-mode-entry-definition entry)))
      (let* ((cache
              (or selinux-mode--permission-set-expansion-cache
                  (setq selinux-mode--permission-set-expansion-cache
                        (make-hash-table :test #'equal))))
             (cached (gethash name cache)))
        (if (and cached (equal (car cached) definition))
            (cdr cached)
          (let ((expansion
                 (selinux-mode--set-expansion-raw definition)))
            (when expansion
              (let ((permissions (make-hash-table :test #'equal))
                    (info (selinux-mode--policy-info))
                    (tokens
                     (split-string
                      (replace-regexp-in-string "[{}]" "" expansion)
                      "[ \t\n]+" t)))
                (dolist (token tokens)
                  (cond
                   ((gethash token (plist-get info :permissions))
                    (puthash token t permissions))
                   ((and (not (member token seen))
                         (let ((nested
                                (selinux-mode-interface-entry token)))
                           (and nested
                                (equal (selinux-mode-entry-kind nested)
                                       "perms"))))
                    (dolist (permission
                             (selinux-mode--permission-set-permissions
                              token seen))
                      (puthash permission t permissions)))))
                (let ((result (hash-table-keys permissions)))
                  (puthash name (cons definition result) cache)
                  result)))))))))

(defun selinux-mode--permission-set-matches-class-p (name class)
  "Return non-nil if permission set NAME only has permissions for CLASS."
  (let ((permissions (selinux-mode--permission-set-permissions name)))
    (and permissions
         (cl-every (lambda (permission)
                     (member class
                             (selinux-mode--permission-classes permission)))
                   permissions))))

(defun selinux-mode--permission-set-names-for-class (class)
  "Return permission set names applicable to object CLASS."
  (let* ((cache
          (or selinux-mode--permission-set-class-cache
              (setq selinux-mode--permission-set-class-cache
                    (make-hash-table :test #'equal))))
         (signature (hash-table-count (selinux-mode--index)))
         (cached (gethash class cache)))
    (if (and cached (equal (car cached) signature))
        (cdr cached)
      (let ((names
             (cl-remove-if-not
              (lambda (name)
                (selinux-mode--permission-set-matches-class-p name class))
              (selinux-mode--permission-set-names))))
        (puthash class (cons signature names) cache)
        names))))

(defun selinux-mode--fuzzy-match-p (query candidate)
  "Return non-nil when QUERY fuzzily matches CANDIDATE."
  (let ((case-fold-search t))
    (or (string= query "")
        (string-match-p (regexp-quote query) candidate)
        (let ((position 0)
              (matched t))
          (cl-loop for char across query
                   while matched
                   do (let ((found (cl-position char candidate
                                                :start position
                                                :test #'char-equal)))
                        (if found
                            (setq position (1+ found))
                          (setq matched nil))))
          matched))))

(defun selinux-mode--completion-candidate-names (kind)
  "Return candidate definition names for KIND in the current context."
  (selinux-mode--schedule-refpolicy-refresh)
  (let* ((class-context (selinux-mode--class-context-p))
         (permission-context-class
          (unless class-context
            (selinux-mode--permission-context-class)))
         (permission-context
          (and (null kind) (not (null permission-context-class))))
         (class (and (stringp permission-context-class)
                     permission-context-class)))
    (if (and class-context
             kind
             (not (member kind '("class" "class-set"))))
        nil
      (let* ((need-tables
             (or (equal kind "type")
                  (equal kind "boolean")
                  (member kind '("attribute" "role" "user"
                                 "sid" "policycap"))
                  (equal kind "perms")
                  (null kind)))
             (local-table
              (and need-tables
                   (selinux-mode--local-type-table-for-completion)))
             (refpolicy-table
              (and need-tables
                   (selinux-mode--refpolicy-type-table-fast)))
             (index-table (selinux-mode--index))
             (policy-info (selinux-mode--policy-info))
             (key (list kind class-context permission-context-class
                        local-table
                        (and local-table (hash-table-count local-table))
                        (plist-get selinux-mode--local-types-cache :revision)
                        refpolicy-table
                        (and refpolicy-table
                             (hash-table-count refpolicy-table))
                        (plist-get selinux-mode--refpolicy-types-cache
                                   :revision)
                        index-table policy-info)))
        (or (cdr (assoc key selinux-mode--completion-candidate-cache))
            (let* ((candidate-names
                    (cond
                     ((and class-context (null kind))
                      (sort (delete-dups
                             (append (selinux-mode--policy-info-names "class")
                                     (selinux-mode--class-set-names)))
                            #'string<))
                     (permission-context
                      (let ((permissions
                             (if class
                                 (selinux-mode--permission-names-for-class
                                  class)
                               (selinux-mode--policy-info-names
                                "permission")))
                            (sets
                             (if class
                                 (selinux-mode--permission-set-names-for-class
                                  class)
                               (selinux-mode--permission-set-names)))
                            (class-sets (selinux-mode--class-set-names)))
                        (sort (delete-dups
                               (append permissions sets class-sets))
                              #'string<)))
                     ((equal kind "type")
                      (sort (delete-dups
                             (cl-remove-if-not
                              (lambda (name)
                                (let ((kinds
                                       (selinux-mode--policy-info-kinds
                                        name)))
                                  (or (null kinds)
                                      (member "type" kinds))))
                              (append
                               (selinux-mode--declaration-names-from-tables
                                "type" (list local-table refpolicy-table))
                               (selinux-mode--policy-info-names "type")
                               (cl-remove-if-not
                                (lambda (name)
                                  (let ((entry
                                         (selinux-mode-interface-entry
                                          name)))
                                    (and entry
                                         (equal
                                          (selinux-mode-entry-kind entry)
                                          "type"))))
                                (selinux-mode-interface-names)))))
                            #'string<))
          ((equal kind "permission")
          (sort (delete-dups
                             (if class
                                 (selinux-mode--permission-names-for-class
                                  class)
                               (selinux-mode--policy-info-names
                                "permission")))
                            #'string<))
                     ((equal kind "perms")
                      (sort (delete-dups
                             (if class
                                 (selinux-mode--permission-set-names-for-class
                                  class)
                               (append
                                (selinux-mode--permission-set-names)
                                (selinux-mode--declaration-names-from-tables
                                 "perms"
                                 (list local-table refpolicy-table)))))
                            #'string<))
                     ((equal kind "boolean")
                      (sort (delete-dups
                             (append
                              (selinux-mode--policy-info-names "boolean")
                              (selinux-mode--declaration-names-from-tables
                               "boolean"
                               (list local-table refpolicy-table))))
                            #'string<))
                     ((member kind '("attribute" "role" "user"))
                      (sort (delete-dups
                             (append
                              (selinux-mode--policy-info-names kind)
                              (selinux-mode--declaration-names-from-tables
                               kind (list local-table refpolicy-table))))
                            #'string<))
                     ((member kind '("sid" "policycap"))
                      (sort (delete-dups
                             (append
                              (selinux-mode--policy-info-names kind)
                              (selinux-mode--declaration-names-from-tables
                               kind (list local-table refpolicy-table))))
                            #'string<))
                     ((assoc kind selinux-mode--policy-info-kind-keys)
                      (sort (delete-dups
                             (selinux-mode--policy-info-names kind))
                            #'string<))
                     ((null kind)
                      (sort (delete-dups
                             (append
                              (selinux-mode-interface-names)
                              (selinux-mode--declaration-names-from-tables
                               "type" (list local-table refpolicy-table))
                              (selinux-mode--declaration-names-from-tables
                               "boolean"
                               (list local-table refpolicy-table))
                              (selinux-mode--declaration-names-from-tables
                               "attribute"
                               (list local-table refpolicy-table))
                              (selinux-mode--declaration-names-from-tables
                               "role"
                               (list local-table refpolicy-table))
                              (selinux-mode--declaration-names-from-tables
                               "user"
                               (list local-table refpolicy-table))
                              (selinux-mode--policy-info-names "type")
                              (selinux-mode--policy-info-names "attribute")
                              (selinux-mode--policy-info-names "role")
                              (selinux-mode--policy-info-names "user")
                              (selinux-mode--policy-info-names "boolean")
                              (selinux-mode--policy-info-names "class")))
                            #'string<))
                     (t
                      (cl-remove-if-not
                       (lambda (name)
                         (let ((entry (selinux-mode-interface-entry name)))
                           (and entry
                                (equal
                                 (selinux-mode-entry-kind entry) kind))))
                       (selinux-mode-interface-names)))))
                   (names
                    (if kind
                        (cl-remove-if-not
                         (lambda (name)
                           (selinux-mode--name-matches-kind-p name kind))
                         candidate-names)
                      candidate-names)))
              (setq selinux-mode--completion-candidate-cache
                    (seq-take
                     (cons (cons key names)
                           (cl-remove-if
                            (lambda (entry) (equal (car entry) key))
                            selinux-mode--completion-candidate-cache))
                     32))
              names))))))

(defun selinux-mode--completion-matches (string predicate kind &optional names)
  "Return definition names matching STRING.
PREDICATE is a completion predicate or nil.  KIND restricts results
to a definition kind such as \"macro\", \"interface\", \"perms\",
\"class-set\", \"type\", \"attribute\", \"role\", \"user\", \"boolean\",
\"class\", or \"permission\".  Optional NAMES supplies the precomputed
candidate list from `selinux-mode--completion-candidate-names'."
  (let* ((names (or names (selinux-mode--completion-candidate-names kind)))
         (matches
          (cl-remove-if-not
           (lambda (name)
             (and (let ((case-fold-search completion-ignore-case))
                    (cl-every (lambda (regexp)
                                (string-match-p regexp name))
                              completion-regexp-list))
                  (selinux-mode--fuzzy-match-p string name)))
           names)))
    (if predicate
        (cl-remove-if-not (lambda (name) (funcall predicate name)) matches)
      matches)))

(defun selinux-mode--completion-result (string predicate action matches)
  "Return completion result for MATCHES according to ACTION."
  (cond
   ((eq action t) matches)
   ((eq action 'lambda)
    (and (member string matches) t))
   ((and (consp action) (eq (car action) 'boundaries))
    (cons 'boundaries (cons 0 (length (cdr action)))))
   ((null matches) nil)
   ((null (cdr matches))
    (let ((match (car matches)))
      (if (string= match string) t match)))
   (t
    (let ((common (try-completion "" matches predicate)))
      (if (and (stringp common)
               (string-prefix-p string common)
               (> (length common) (length string)))
          common
        string)))))

(defun selinux-mode--completion-table
    (string predicate action kind &optional candidates)
  "Programmed completion table for SELinux policy definitions.
STRING is the current completion input, PREDICATE is the completion
predicate, ACTION is the programmed-completion action, and KIND is
the optional definition kind restriction.  Optional CANDIDATES is a
precomputed candidate list."
  (if (eq action 'metadata)
      '(metadata)
    (selinux-mode--completion-result
     string predicate action
     (selinux-mode--completion-matches
      string predicate kind
      (or candidates
          (selinux-mode--completion-candidate-names kind))))))

(defun selinux-mode--completion-table-for-kind (kind &optional candidates)
  "Return a programmed completion table restricted to KIND.
CANDIDATES, when non-nil, is a precomputed candidate list."
  (let (all-candidates
        cache)
    (lambda (string predicate action)
      (if (eq action 'metadata)
          '(metadata)
        (unless all-candidates
          (setq all-candidates
                (or candidates
                    (selinux-mode--completion-candidate-names kind))))
        (let ((key (cons string predicate)))
          (unless (and cache (equal (car cache) key))
            (setq cache
                  (cons key
                        (selinux-mode--completion-matches
                         string predicate kind all-candidates)))))
        (selinux-mode--completion-result
         string predicate action (cdr cache))))))

(defun selinux-mode--completion-exit (candidate _status kind-prefix)
  "Remove KIND-PREFIX before the just-inserted CANDIDATE."
  (when kind-prefix
    (let* ((candidate (substring-no-properties candidate))
           (candidate-start (- (point) (length candidate))))
      (when (and (>= candidate-start (point-min))
                 (string= (buffer-substring-no-properties
                           candidate-start
                           (min (point-max)
                                (+ candidate-start (length candidate))))
                          candidate))
        (let ((prefix-start (- candidate-start (length kind-prefix))))
          (when (and (>= prefix-start (point-min))
                     (string= (buffer-substring-no-properties
                               prefix-start candidate-start)
                              kind-prefix))
            (delete-region prefix-start candidate-start)))))))

(defun selinux-mode-documentation (candidate &optional kind)
  "Return documentation for CANDIDATE, or nil.
When KIND is non-nil, restrict entry lookup to that kind."
  (let* ((effective-kind (or kind
                             (selinux-mode--candidate-kind candidate)))
         (entry (selinux-mode--completion-entry candidate))
         (entry (and entry
                     (equal (selinux-mode-entry-kind entry)
                            effective-kind)
                     entry)))
    (let ((result
           (if entry
               (let ((documentation
                      (selinux-mode--entry-documentation entry))
                     (definition (selinux-mode-entry-definition entry)))
                 (let ((result
                        (cond
                         ((and documentation definition)
                          (concat documentation "\n\n" definition))
                         (documentation documentation)
                         (definition definition))))
                   (if (and result
                            (member (selinux-mode-entry-kind entry)
                                    '("perms" "class-set")))
                       (selinux-mode--fill-doc-block result)
                     result)))
             (when-let* ((policy-kind (selinux-mode--policy-info-kind
                                       candidate effective-kind)))
               (selinux-mode--fill-doc-block
                (format "%s %s: %s"
                        policy-kind candidate
                        (selinux-mode--policy-info-description
                         candidate policy-kind)))))))
      (if (and result (equal effective-kind "boolean"))
          (if-let* ((default (selinux-mode--boolean-default candidate)))
              (concat result "\n\nDefault: " default)
            result)
        result))))

(defun selinux-mode--set-expansion-raw (definition)
  "Return the brace-delimited body from set DEFINITION, or nil."
  (when (stringp definition)
    (let ((open (string-match "{" definition)))
      (when open
        (let ((close (string-match "}" definition open)))
          (when close
            (replace-regexp-in-string
             "[ \t\n]+" " "
             (substring definition open (1+ close)))))))))

(defun selinux-mode--set-expansion (name)
  "Return the brace-delimited expansion of set NAME, or nil."
  (let ((entry (selinux-mode-interface-entry name)))
    (when (and entry
               (member (selinux-mode-entry-kind entry) '("class-set" "perms")))
      (selinux-mode--set-expansion-raw
       (selinux-mode-entry-definition entry)))))

(defun selinux-mode--permission-classes (name)
  "Return known classes that support permission NAME, or nil."
  (let ((info (selinux-mode--policy-info)))
    (when (gethash name (plist-get info :permissions))
      (gethash name (plist-get info :permission-classes)))))

(defun selinux-mode--permission-owners (name)
  "Return declarations that define permission NAME, or nil."
  (let ((info (selinux-mode--policy-info)))
    (when (gethash name (plist-get info :permissions))
      (gethash name (plist-get info :permission-owners)))))

;;; Permission descriptions

;; Short descriptions of SELinux permissions, adapted from the SELinux Notebook,
;; Appendix A (Object Classes and Permissions):
;; https://github.com/SELinuxProject/selinux-notebook

(defconst selinux-mode-permission-definitions
  '(
    ("accept" . "Accept a connection.")
    ("access" . "Access one or more partition keys based on their subnet.")
    ("acquire_svc" . "Open a virtual circuit (communications channel).")
    ("add" . "Unused.")
    ("add_child" . "Add new window. Normally SystemLow for MLS systems.")
    ("add_color" . "Add a colour.")
    ("add_glyph" . "Create glyph for cursor")
    ("add_name" . "Add entry to the directory.")
    ("admin" . "Allow the nscd(8) daemon to be shut down.")
    ("allowed" . "Check whether an io_uring operation is allowed.")
    ("append" . "Append to file.")
    ("associate" . "shm - Get shared memory ID. msgq - Get message ID. sem - Get semaphore ID.")
    ("association" . "Allow an SCTP association.")
    ("attach_queue" . "Attach to an interface queue.")
    ("audit_access" . "Dontaudit hook for access()/faccessat() denials; does not control access decisions.")
    ("audit_control" . "Change auditing rules. Set login UID.")
    ("audit_read" . "Allow reading audits logs.")
    ("audit_write" . "Send audit messages from user space.")
    ("bell" . "Unused.")
    ("bind" . "Bind to a name.")
    ("blend" . "Allow window transparency/compositing blend operations.")
    ("block_suspend" . "Prevent system suspends (was epollwakeup)")
    ("bpf" . "Allow bpf() syscalls and loading BPF programs.")
    ("call" . "Perform a binder IPC to a given target process (can A call B?).")
    ("check_context" . "Determine whether the context is valid by querying the security server.")
    ("checkpoint_restore" . "Allow checkpoint/restore of process state.")
    ("chfn" . "Change another users finger info.")
    ("chown" . "Allow changing file and group ownership.")
    ("chsh" . "Change another users shell.")
    ("cmd" . "Use IORING_OP_URING_CMD on a given file.")
    ("compute_av" . "Compute an access vector decision.")
    ("compute_create" . "Compute a context for a newly created object.")
    ("compute_member" . "Compute a context for a polyinstantiated member.")
    ("compute_relabel" . "Compute a context for a relabel decision.")
    ("compute_user" . "Compute a context for a user decision.")
    ("confidentiality" . "Kernel features that allow userspace to extract confidential information from the kernel are disabled.")
    ("connect" . "Initiate a connection.")
    ("connectto" . "Connect to server socket.")
    ("contains" . "Check configuration file contains a valid context entry.")
    ("copy" . "Copy the data")
    ("cpu" . "Monitor cpu")
    ("create" . "Create a new object.")
    ("create_files_as" . "Grant a process the right to nominate a file creation label for a kernel service to use.")
    ("crontab" . "crontab another user.")
    ("dac_override" . "Overrides all DAC including ACL execute access.")
    ("dac_read_search" . "Overrides DAC for read and directory search.")
    ("debug" . "TBC")
    ("delete" . "Required to delete from a table with a DELETE statement, or when removing the table contents with a TRUNCATE statement.")
    ("destroy" . "Destroy the object.")
    ("disable" . "Unused.")
    ("drop" . "Delete (DROP) a database object.")
    ("dyntransition" . "Dynamically transition to a new context using setcon(3).")
    ("egress" . "Each packet leaving the system must pass an egress access control. Also requires the node sendto permission.")
    ("enable" . "Enable default target/file.")
    ("enqueue" . "Send message to message queue.")
    ("entrypoint" . "Use a file as an entry point into a new domain via a transition.")
    ("execheap" . "Make the heap executable.")
    ("execmem" . "Make executable an anonymous mapping or private file mapping that is writable.")
    ("execmod" . "Execute a modified (copy-on-write) file in memory.")
    ("execstack" . "Make the main process stack executable.")
    ("execute" . "Execute the file with domain transition.")
    ("execute_no_trans" . "Execute a file in the caller's domain without a domain transition.")
    ("expand" . "Allows the expansion of a 'view'.")
    ("export" . "Export a binary large object by calling the lo_export() function.")
    ("firmware_load" . "Load firmware updates through the Linux firmware API.")
    ("force_cursor" . "Get window focus.")
    ("fork" . "Create new process using fork(2).")
    ("forward_in" . "Allow inbound forwarded packets.")
    ("forward_out" . "Allow outbound forwarded packets.")
    ("fowner" . "Grant all file operations otherwise restricted due to different ownership except where FSETID capability is applicable.")
    ("freeze" . "Unused.")
    ("fsetid" . "Ignore ownership mismatch when sending signals.")
    ("get_param" . "Get a database configuration parameter.")
    ("get_property" . "Required to create a device context (source code).")
    ("get_value" . "Get a value from the sequence generator object.")
    ("getattr" . "Get object attributes.")
    ("getcap" . "Get Linux capabilities of process.")
    ("getfocus" . "Unused.")
    ("getgrp" . "Get group information.")
    ("gethost" . "Get host information.")
    ("getnetgrp" . "Get network group information.")
    ("getopt" . "Get socket options.")
    ("getpgid" . "Get group Process ID of another process.")
    ("getpwd" . "Get password information.")
    ("getrlimit" . "Get process rlimit information.")
    ("getsched" . "Get scheduling information of another process.")
    ("getserv" . "Get service information.")
    ("getsession" . "Get session ID of another process.")
    ("getstat" . "Get the AVC stats from the nscd daemon.")
    ("grab" . "Set window focus.")
    ("halt" . "Allow systemd to close down.")
    ("hide" . "Hide a drawable object. Not applicable to the root windows as it cannot be hidden.")
    ("hide_cursor" . "TBC")
    ("impersonate" . "Perform a binder IPC on behalf of another process (can A impersonate B on an IPC).")
    ("implement" . "Whether the language can be implemented or not for the SQL procedure.")
    ("import" . "Import a file as a binary large object by calling the lo_import() function.")
    ("ingress" . "Each packet entering the system must pass an ingress access control. Also requires the node recvfrom permission.")
    ("insert" . "Required to insert into a table with an INSERT statement, or when restoring it with a COPY FROM statement.")
    ("install" . "Copy a virtual colormap into the display hardware.")
    ("install_module" . "Required to install a dynamic link library.")
    ("integrity" . "Kernel features that allow userspace to modify the running kernel are disabled.")
    ("ioctl" . "I/O control system call requests.")
    ("ipc_info" . "Get info about an IPC object.")
    ("ipc_lock" . "Grants the capability to lock non-shared and shared memory segments.")
    ("ipc_owner" . "Grant the ability to ignore IPC ownership checks.")
    ("kernel" . "Monitor kernel")
    ("kexec_image_load" . "Load a new kernel image for kexec.")
    ("kexec_initramfs_load" . "Load an initrd image for kexec.")
    ("kill" . "Allow signal raising for any process.")
    ("lease" . "Grants ability to take leases on a file.")
    ("link" . "Create hard link.")
    ("linux_immutable" . "Grant privilege to modify S_IMMUTABLE and S_APPEND file attributes on supporting filesystems.")
    ("list_child" . "Return child window IDs and stacking order.")
    ("list_property" . "Unused.")
    ("listen" . "Listen for connections.")
    ("load" . "Load services.")
    ("load_module" . "Required to load a dynamic link library.")
    ("load_policy" . "Load the security policy into the kernel.")
    ("lock" . "Set and unset file locks.")
    ("mac_admin" . "Allow MAC policy changes, including deferred context mapping.")
    ("mac_override" . "Allow MAC policy to be overridden (not used).")
    ("manage" . "Manage/create window contexts.")
    ("manage_subnet" . "Allow send and receive of subnet management packets on the end port specified by the device name and port.")
    ("map" . "Allow a file to be memory mapped via mmap(2).")
    ("map_create" . "Create map")
    ("map_create_as" . "Create a BPF map on behalf of another object.")
    ("map_read" . "Read map")
    ("map_write" . "Write to map")
    ("mknod" . "Grants permission to creation of character and block device nodes.")
    ("mmap_zero" . "Allow mapping low memory addresses (mmap_min_addr restriction).")
    ("module_load" . "Read a file that is a kernel module.")
    ("module_request" . "Request the kernel to load a module.")
    ("mount" . "Mount filesystem.")
    ("mounton" . "Use as mount point.")
    ("name_bind" . "AF_INET - Controls relationship between a socket and the port number. AF_UNIX - Controls relationship between a socket and the file.")
    ("name_connect" . "Connect to a specific port type.")
    ("net_admin" . "Grant network administration capabilities (interfaces, firewall, routing, etc.).")
    ("net_bind_service" . "Allow binding to privileged ports/services.")
    ("net_broadcast" . "Allow network broadcasting and listening to incoming multicasts.")
    ("net_raw" . "Allow opening raw sockets and packet sockets.")
    ("next_value" . "Get and increment value.")
    ("nlmsg" . "Send or receive netlink messages.")
    ("nlmsg_read" . "Get IPSec configuration information.")
    ("nlmsg_readpriv" . "List auditing configuration rules.")
    ("nlmsg_relay" . "Send userspace audit messages to theaudit service.")
    ("nlmsg_tty_audit" . "Control TTY auditing.")
    ("nlmsg_write" . "Set IPSec configuration information.")
    ("nnp_transition" . "Allow domain transitions under no_new_privs.")
    ("noatsecure" . "Disable secure mode environment cleansing.")
    ("node_bind" . "Bind to a node.")
    ("nosuid_transition" . "Enables SELinux domain transitions to occur on nosuid mount(8)")
    ("open" . "Open the object.")
    ("override" . "Allow setting the override-redirect bit on the window. Not applicable to the root windows as it cannot be overridden.")
    ("override_creds" . "Use another process's credentials via an io_uring personality.")
    ("passwd" . "Change another users passwd.")
    ("paste" . "Paste the data")
    ("paste_after_confirm" . "Paste after user confirmation.")
    ("perfmon" . "Allow system performance monitoring and observability operations.")
    ("policy_load" . "Load a policy from userspace for a kernel subsystem.")
    ("polmatch" . "Match IPSec Security Policy Database (SPD) context (-ctx) entries to an SELinux domain (contained in the Security Association Database...")
    ("prog_load" . "Load program")
    ("prog_load_as" . "Load a BPF program on behalf of another object.")
    ("prog_run" . "Run program")
    ("ptrace" . "Trace program execution of parent (ptrace(2)).")
    ("query" . "Query for an extension.")
    ("quotaget" . "Get quota information.")
    ("quotamod" . "Modify quota information.")
    ("quotaon" . "Enable quotas.")
    ("read" . "Read contents of the object.")
    ("read_policy" . "Read the kernel policy to userspace.")
    ("reboot" . "Allow reboot by system manager.")
    ("receive" . "Read (and remove) message from queue.")
    ("record" . "TBC")
    ("recv" . "Receive packets from a labeled networking peer.")
    ("recvfrom" . "Receive datagrams from socket.")
    ("relabelfrom" . "Change the security context from the existing type.")
    ("relabelto" . "Change the security context to a new type.")
    ("reload" . "Allow reload.")
    ("remount" . "Remount existing mount.")
    ("remove" . "Unused.")
    ("remove_child" . "Remove child window. Normally SystemLow for MLS systems.")
    ("remove_color" . "Remove a colour")
    ("remove_glyph" . "Free glyph")
    ("remove_name" . "Remove an entry from the directory.")
    ("rename" . "Rename file.")
    ("reparent" . "Change parent directory.")
    ("rlimitinh" . "Inherit rlimit information from parent process.")
    ("rmdir" . "Remove directory.")
    ("rootok" . "pam_rootok check - skip authentication.")
    ("saver_getattr" . "Get X screen saver attributes.")
    ("saver_hide" . "Hide the X screen saver.")
    ("saver_setattr" . "Set X screen saver attributes.")
    ("saver_show" . "Show the X screen saver.")
    ("search" . "Search directory.")
    ("select" . "Required to refer to a table with a SELECT statement or to dump the table contents with a COPY TO statement.")
    ("send" . "Send outbound locally generated packets.")
    ("send_msg" . "Send a message.")
    ("sendto" . "Send datagrams to socket.")
    ("set_context_mgr" . "Register self as the Binder context manager (servicemanager).")
    ("set_param" . "Set a database configuration parameter.")
    ("set_property" . "Unused.")
    ("set_value" . "Set an arbitrary value.")
    ("setattr" . "Change object attributes.")
    ("setbool" . "Change a boolean value in the active policy.")
    ("setcap" . "Set Linux capabilities of process.")
    ("setcheckreqprot" . "Set whether SELinux checks original or modified protection (deprecated).")
    ("setcontext" . "Set the context of an IPSec association on creation.")
    ("setcurrent" . "Set the current process context.")
    ("setenforce" . "Change the SELinux enforcement state (permissive or enforcing).")
    ("setexec" . "Set security context of executed process by setexecon(3).")
    ("setfcap" . "Allow the assignment of file capabilities.")
    ("setfocus" . "Unused.")
    ("setfscreate" . "Set security context by setfscreatecon(3).")
    ("setgid" . "Allow setgid(2) allow setgroups(2) allow fake gids on credentials passed over a socket.")
    ("setkeycreate" . "Set security context by setkeycreatecon(3).")
    ("setopt" . "Set socket options.")
    ("setpcap" . "Transfer capability maps from current process to any process.")
    ("setpgid" . "Set group Process ID of another process.")
    ("setrlimit" . "Change process rlimit information.")
    ("setsched" . "Modify scheduling information of another process.")
    ("setsecparam" . "Set kernel AVC tuning parameters.")
    ("setsockcreate" . "Set security context by setsockcreatecon(3).")
    ("setuid" . "Allow all setsuid(2) type calls including fsuid. Allow passing of forged pids on credentials passed over a socket.")
    ("share" . "Allow state sharing with cloned or forked process.")
    ("shmemgrp" . "Get shmem group file descriptor.")
    ("shmemhost" . "Get shmem host descriptor. ??")
    ("shmemnetgrp" . "Get network group shared-memory descriptor.")
    ("shmempwd" . "Get password shared-memory descriptor.")
    ("shmemserv" . "Get service shared-memory descriptor.")
    ("show" . "Show window. Not applicable to the root windows as it cannot be hidden.")
    ("show_cursor" . "TBC")
    ("shutdown" . "Terminate connection.")
    ("sigchld" . "Send SIGCHLD signal.")
    ("siginh" . "Inherit signal state from parent process.")
    ("sigkill" . "Send SIGKILL signal.")
    ("signal" . "Send a signal other than SIGKILL, SIGSTOP, or SIGCHLD.")
    ("signull" . "Test for existence of another process without sending a signal.")
    ("sigstop" . "Send SIGSTOP signal")
    ("sqpoll" . "Use an io_uring asynchronous polling thread.")
    ("start" . "Unused.")
    ("status" . "Obtain systemd status")
    ("stop" . "Unused.")
    ("sys_admin" . "Grant broad system administration capabilities (mount, hostname, syslog, quotas, etc.).")
    ("sys_boot" . "Grant ability to reboot the system.")
    ("sys_chroot" . "Grant use of the chroot(2) call.")
    ("sys_module" . "Allow unrestricted kernel module loading/unloading.")
    ("sys_nice" . "Grants privilege to change priority of any process. Grants change of scheduling algorithm used by any process.")
    ("sys_pacct" . "Allow modification of accounting for any process.")
    ("sys_ptrace" . "Allow ptrace of any process.")
    ("sys_rawio" . "Grant permission to use ioperm(2) and iopl(2) as well as the ability to send messages to USB devices via /proc/bus/usb.")
    ("sys_resource" . "Grant resource/limit override capabilities (rlimits, quotas, swap, etc.).")
    ("sys_time" . "Grant permission to set system time and to set the real-time lock.")
    ("sys_tty_config" . "Grant permission to configure tty devices.")
    ("syslog" . "Configure kernel printk()/syslog behavior.")
    ("syslog_console" . "Control output of kernel messages to the console.")
    ("syslog_mod" . "Clear the kernel message buffer.")
    ("syslog_read" . "Read kernel messages.")
    ("tracepoint" . "Set tracepoints")
    ("transfer" . "Transfer a binder reference to another process (can A transfer a binder reference to B?).")
    ("transition" . "Transition to a new context on exec().")
    ("translate" . "Translate a raw label to a meaningful text string.")
    ("uninstall" . "Remove a virtual colormap from the display hardware.")
    ("unix_read" . "Read.")
    ("unix_write" . "Write or append.")
    ("unlink" . "Delete file (or remove hard link).")
    ("unmount" . "Unmount filesystem.")
    ("unused_perm" . "Reserved, unused permission.")
    ("update" . "Required to update a table with an UPDATE statement.")
    ("use" . "Unused.")
    ("use_as_override" . "Nominate an alternate SID for kernel services acting on behalf of another process.")
    ("validate_trans" . "Compute a validatetrans rule.")
    ("view" . "View a keyring.")
    ("wake_alarm" . "Trigger the system to wake up.")
    ("watch" . "Watch for file changes.")
    ("watch_mount" . "Watch for mount changes.")
    ("watch_mountns" . "Watch for mount namespace changes.")
    ("watch_reads" . "Receive notifications for read-exclusive events.")
    ("watch_sb" . "Watch for superblock changes.")
    ("watch_with_perm" . "Allow fanotify permission events.")
    ("write" . "Write or append to the object.")
    ("x509_certificate_load" . "Load an X.509 certificate into the kernel.")
    )
  "Alist mapping SELinux permission names to short descriptions.")

(defun selinux-mode--permission-definition (name)
  "Return a short description for permission NAME, or nil."
  (cdr (assoc name selinux-mode-permission-definitions)))

(defun selinux-mode--policy-info-kinds (name)
  "Return the list of policy-info kinds of NAME."
  (let* ((cache
          (or selinux-mode--policy-kind-cache
              (setq selinux-mode--policy-kind-cache
                    (make-hash-table :test #'equal))))
         (missing :missing)
         (cached (gethash name cache missing)))
    (if (and (not (eq cached missing))
             (listp cached))
        cached
      (let* ((info (selinux-mode--policy-info))
             (kinds
              (cl-loop for entry in selinux-mode--policy-info-kind-keys
                       when (gethash name (plist-get info (cdr entry)))
                       collect (car entry))))
        (puthash name kinds cache)
        kinds))))

(defun selinux-mode--policy-info-kind (name &optional preferred-kind)
  "Return the policy-info kind of NAME, or nil.
When PREFERRED-KIND is non-nil and NAME has that kind, prefer it."
  (let ((kinds (selinux-mode--policy-info-kinds name)))
    (or (and preferred-kind
             (member preferred-kind kinds)
             preferred-kind)
        (car kinds))))

(defun selinux-mode--policy-info-kind-p (name kind)
  "Return non-nil if NAME has policy-info KIND."
  (let* ((key (cdr (assoc kind selinux-mode--policy-info-kind-keys)))
         (table (and key (plist-get (selinux-mode--policy-info) key))))
    (and (hash-table-p table)
         (gethash name table)
         t)))

(defun selinux-mode--policy-info-names (kind)
  "Return policy-info symbol names for KIND, or nil."
  (let ((key (cdr (assoc kind selinux-mode--policy-info-kind-keys))))
    (when key
      (hash-table-keys (plist-get (selinux-mode--policy-info) key)))))

(defun selinux-mode--name-matches-kind-p (name kind)
  "Return non-nil if completion candidate NAME belongs to KIND.
KIND is a definition kind string such as \"attribute\", \"class\", or
\"permission\".  This is the final strict kind filter for candidates."
  (cond
   ((null kind) t)
   ((equal kind "type")
    (let ((kinds (selinux-mode--policy-info-kinds name)))
      (or (null kinds)
          (member "type" kinds))))
  ((assoc kind selinux-mode--policy-info-kind-keys)
    (or (selinux-mode--policy-info-kind-p name kind)
        (and (member kind '("boolean" "attribute" "role" "user"
                            "sid" "policycap"))
             (selinux-mode--local-declaration-entry name kind)
             t)))
  (t
    (or (cl-some (lambda (entry)
                   (equal (selinux-mode-entry-kind entry) kind))
                 (selinux-mode-interface-entries name))
        (and (selinux-mode--local-declaration-entry name kind)
             t)))))

(defun selinux-mode--policy-info-description (name kind)
  "Return a short description for policy-info symbol NAME of KIND."
  (pcase kind
    ("permission"
     (let ((classes (selinux-mode--permission-classes name))
           (owners (selinux-mode--permission-owners name)))
       (concat (or (selinux-mode--permission-definition name)
                   "SELinux permission.")
               (cond
                ((and classes (<= (length classes) 12))
                 (format " [supported by classes %s]"
                         (mapconcat #'identity classes ", ")))
                (owners
                 (format " [declared in %s; %d classes support it]"
                         (mapconcat #'identity owners ", ")
                         (length classes)))
                (classes
                 (format " [supported by classes %s]"
                         (mapconcat #'identity classes ", ")))))))
    ("attribute" "SELinux type attribute.")
    ("role" "SELinux role.")
    ("user" "SELinux user.")
    ("boolean" "SELinux boolean.")
    ("sid" "SELinux initial SID.")
    ("policycap" "SELinux policy capability.")
    ("class" "SELinux object class.")
    ("type" "Defined in the installed policy.")
    (_ nil)))

(defun selinux-mode--permission-eldoc (identifier)
  "Return eldoc string for permission IDENTIFIER."
  (let* ((description (selinux-mode--permission-definition identifier))
         (classes (selinux-mode--permission-classes identifier))
         (owners (selinux-mode--permission-owners identifier))
         (support
          (cond
           ((and classes (<= (length classes) 12))
            (format "supported by classes %s"
                    (mapconcat #'identity classes ", ")))
           (owners
            (format "declared in %s; %d classes support it"
                    (mapconcat #'identity owners ", ")
                    (length classes)))
           (classes
            (format "supported by classes %s"
                    (mapconcat #'identity classes ", "))))))
    (when (or description support)
      (selinux-mode--fill-doc-block
       (format "permission %s: %s%s"
               identifier
               (or description "SELinux permission.")
               (if support (format " [%s]" support) ""))))))

(defconst selinux-mode--type-identifier-regexp
  "\\_<[A-Za-z_][A-Za-z0-9_]*_t\\_>"
  "Regexp matching type-like `_t' identifiers.")

(defun selinux-mode--queue-type-classification (names)
  "Queue NAMES for asynchronous policy kind classification."
  (let ((cache selinux-mode--policy-kind-cache)
        (missing :missing))
    (dolist (name names)
      (unless (and cache
                   (not (eq (gethash name cache missing) missing)))
        (cl-pushnew name selinux-mode--pending-type-names
                    :test #'equal))))
  (when selinux-mode--pending-type-names
    (when selinux-mode--type-classification-timer
      (cancel-timer selinux-mode--type-classification-timer))
    (setq selinux-mode--type-classification-timer
          (run-with-idle-timer
           0.05 nil #'selinux-mode--classify-pending-types))))

(defun selinux-mode--classify-pending-types ()
  "Classify newly seen `_t' identifiers and populate the kind cache."
  (when selinux-mode--type-classification-timer
    (cancel-timer selinux-mode--type-classification-timer)
    (setq selinux-mode--type-classification-timer nil))
  (let ((names (prog1 selinux-mode--pending-type-names
                 (setq selinux-mode--pending-type-names nil))))
    (dolist (name names)
      (selinux-mode--policy-info-kind name))))

(defun selinux-mode--after-change (beg end _old-length)
  "Queue newly inserted `_t' identifiers between BEG and END."
  (save-excursion
    (let* ((start (progn (goto-char (max (point-min) beg))
                         (line-beginning-position)))
           (finish (progn (goto-char (min (point-max) end))
                          (line-end-position)))
           names)
      (goto-char start)
      (while (re-search-forward selinux-mode--type-identifier-regexp
                                finish t)
        (let ((position (match-beginning 0))
              (name (match-string-no-properties 0)))
          (unless (save-excursion
                    (goto-char position)
                    (beginning-of-line)
                    (looking-at-p "[ \t]*[#;]"))
            (push name names))))
      (when names
        (selinux-mode--queue-type-classification names)))))

(defun selinux-mode--eldoc-documentation (&rest _callback)
  "Return eldoc documentation for the SELinux symbol at point."
  (when-let* ((identifier (selinux-mode--xref-identifier-at-point)))
    ;; Type-like `_t' names have no eldoc documentation; skip all queries.
    (unless (string-suffix-p "_t" identifier)
      (when-let* ((documentation
                   (let ((entry (selinux-mode-interface-entry identifier)))
                     (cond
                      ((and entry
                            (member (selinux-mode-entry-kind entry)
                                    '("interface" "macro")))
                       (when-let* ((kind (selinux-mode-entry-kind entry)))
                         (let ((documentation
                                (selinux-mode--entry-documentation entry)))
                           (format "%s %s: defined in %s:%d (M-. to jump)%s"
                                   (if (equal kind "interface")
                                       "interface"
                                     "macro")
                                   identifier
                                   (selinux-mode--entry-relative-file
                                    (selinux-mode-entry-file entry))
                                   (selinux-mode-entry-line entry)
                                   (if documentation
                                       (concat "\n\n" documentation)
                                     "")))))
                      ((and entry
                            (member (selinux-mode-entry-kind entry)
                                    '("class-set" "perms")))
                       (when-let* ((expansion
                                    (selinux-mode--set-expansion identifier)))
                         (let* ((header
                                 (selinux-mode--fill-doc-block
                                  (format "%s %s = %s"
                                          (if (equal (selinux-mode-entry-kind
                                                      entry)
                                                     "class-set")
                                              "class set"
                                            "permission set")
                                          identifier
                                          expansion)))
                                (documentation
                                 (selinux-mode--entry-documentation entry)))
                           (if documentation
                               (concat header "\n\n" documentation)
                             header))))
                      (t
                       (let ((policy-kind
                              (selinux-mode--policy-info-kind identifier)))
                         (cond
                          ((equal policy-kind "boolean")
                           (let ((entry
                                  (selinux-mode--local-boolean-entry
                                   identifier))
                                 (default
                                  (selinux-mode--boolean-default
                                   identifier)))
                             (if entry
                                 (let ((doc
                                        (selinux-mode--entry-documentation
                                         entry)))
                                   (format "boolean %s: declared in %s:%d (M-. to jump)%s%s"
                                           identifier
                                           (abbreviate-file-name
                                            (selinux-mode-entry-file entry))
                                           (selinux-mode-entry-line entry)
                                           (if doc
                                               (concat "\n\n" doc)
                                             "")
                                           (if default
                                               (concat "\n\nDefault: "
                                                       default)
                                             "")))
                               (format "boolean %s: SELinux boolean.%s"
                                       identifier
                                       (if default
                                           (format " Default: %s."
                                                   default)
                                         "")))))
                          ((and policy-kind
                                (not (equal policy-kind "type")))
                           (if (equal policy-kind "permission")
                               (selinux-mode--permission-eldoc identifier)
                             (format "%s %s: %s"
                                     policy-kind identifier
                                     (selinux-mode--policy-info-description
                                      identifier policy-kind)))))))))))
        (selinux-mode--wrap-doc-lines documentation)))))

(defun selinux-mode--doc-buffer (candidate &optional kind)
  "Return a buffer containing documentation for CANDIDATE.
When KIND is non-nil, restrict entry lookup to that kind."
  (when-let* ((definition (selinux-mode-documentation candidate kind)))
    (let ((buffer (generate-new-buffer
                   (format " *selinux-mode-doc:%s*" candidate))))
      (with-current-buffer buffer
        (insert definition)
        (goto-char (point-min))
        (set-buffer-modified-p nil)
        (current-buffer)))))

;;; Imenu and defun navigation

(defun selinux-mode-imenu-create-index ()
  "Create an imenu index for definitions in the current buffer."
  (let ((extension (downcase (or (selinux-mode--file-extension) "")))
        (groups (make-hash-table :test #'equal)))
    (cl-flet ((add-entry
               (category name position)
               (puthash category
                        (append (gethash category groups)
                                (list (cons name position)))
                        groups)))
      (save-excursion
        (if (string= extension "cil")
            (progn
              (goto-char (point-min))
              (while (re-search-forward
                      (concat "^[ \t]*(\\(type\\|typealias\\|"
                              "role\\|user\\|boolean\\|tunable\\|class\\|"
                              "common\\|sid\\|policycap\\|"
                              "classpermission\\|classpermissionset\\)"
                              "[ \t]+\\([A-Za-z_][A-Za-z0-9_]*\\)")
                      nil t)
                (let ((keyword (match-string 1))
                      (name (match-string 2))
                      (position (match-beginning 0)))
                  (add-entry
                   (pcase keyword
                     ((or "type" "typealias") "Type")
                     ("role" "Role")
                     ("user" "User")
                     ((or "boolean" "tunable") "Boolean")
                     ("class" "Class")
                     ("common" "Class")
                     ("sid" "SID")
                     ("policycap" "Other")
                     ((or "classpermission" "classpermissionset") "Other")
                     (_ "Other"))
                   name position)))
              (goto-char (point-min))
              (while (re-search-forward
                      (concat "^[ \t]*(typebounds[ \t]+"
                              "\\([A-Za-z_][A-Za-z0-9_]*\\)[ \t]+"
                              "\\([A-Za-z_][A-Za-z0-9_]*\\)")
                      nil t)
                (let ((position (match-beginning 0)))
                  (dolist (name (list (match-string-no-properties 1)
                                      (match-string-no-properties 2)))
                    (add-entry "Type" name position)))))
          (unless (string= extension "fc")
            (goto-char (point-min))
            (while (re-search-forward
                    "^[ \t]*\\(interface\\|template\\|define\\)(`\\([^']+\\)',"
                    nil t)
              (let ((keyword (match-string 1))
                    (name (match-string 2))
                    (position (match-beginning 0)))
                (add-entry
                 (pcase keyword
                   ("interface" "Interface")
                   ("template" "Template")
                   ("define" "Macro")
                   (_ "Other"))
                 name position)))
            (goto-char (point-min))
            (let* ((require-ranges
                    (copy-sequence (selinux-mode--require-block-ranges)))
                   (regexp
                    (concat "^[ \t]*\\_<\\(type\\|typealias\\|attribute\\|"
                            "attribute_role\\|role\\|roleattribute\\|user\\|"
                            "userattribute\\|bool\\|tunable\\|class\\|common\\|"
                            "sid\\|policycap\\)\\_>[ \t]+"
                            "\\([A-Za-z_][A-Za-z0-9_]*\\)")))
              (while (re-search-forward regexp nil t)
                (let ((keyword (match-string 1))
                      (name (match-string 2))
                      (position (match-beginning 0)))
                  (while (and require-ranges
                              (<= (cdar require-ranges) position))
                    (setq require-ranges (cdr require-ranges)))
                  (unless (and require-ranges
                               (>= position (caar require-ranges))
                               (< position (cdar require-ranges)))
                    (add-entry
                     (pcase keyword
                       ((or "type" "typealias") "Type")
                       ((or "attribute" "attribute_role") "Attribute")
                       ((or "role" "roleattribute") "Role")
                       ((or "user" "userattribute") "User")
                       ((or "bool" "tunable") "Boolean")
                       ((or "class" "common") "Class")
                       ("sid" "SID")
                       ("policycap" "Other")
                     (_ "Other"))
                     name position)))))
            (goto-char (point-min))
            (let ((require-ranges
                   (copy-sequence (selinux-mode--require-block-ranges))))
              (while (re-search-forward
                      (concat "^[ \t]*typebounds[ \t]+\\([^;#\n]*\\)")
                      nil t)
                (let ((position (match-beginning 0))
                      (names-part (match-string-no-properties 1))
                      (name-position 0))
                  (while (and require-ranges
                              (<= (cdar require-ranges) position))
                    (setq require-ranges (cdr require-ranges)))
                  (unless (and require-ranges
                               (>= position (caar require-ranges))
                               (< position (cdar require-ranges)))
                    (while (string-match
                            "\\_<\\([A-Za-z_][A-Za-z0-9_]*\\)\\_>"
                            names-part name-position)
                      (add-entry "Type" (match-string 1 names-part)
                                 position)
                      (setq name-position (match-end 0)))))))))))
    (let (index)
      (dolist (category '("Interface" "Template" "Macro" "Type"
                          "Attribute" "Role" "User" "Boolean"
                          "Class" "SID" "Other"))
        (let ((entries (gethash category groups)))
          (when entries
            (push (cons category
                        (mapcar (lambda (entry)
                                  (cons (car entry) (cdr entry)))
                                entries))
                  index))))
      (nreverse index))))

(defvar-local selinux-mode--defun-forms-cache nil
  "Cached top-level policy form ranges for defun navigation.")

(defun selinux-mode--cil-defun-forms ()
  "Return (START . END) ranges of top-level CIL forms in the buffer."
  (save-excursion
    (goto-char (point-min))
    (let ((stack nil)
          forms
          in-string
          escape
          comment)
      (while (not (eobp))
        (let ((char (char-after)))
          (cond
           (comment
            (when (eq char ?\n)
              (setq comment nil)))
           (in-string
            (cond
             (escape (setq escape nil))
             ((eq char ?\\) (setq escape t))
             ((eq char ?\") (setq in-string nil))))
           ((eq char ?\;) (setq comment t))
           ((eq char ?\") (setq in-string t))
           ((eq char ?\()
            (push (point) stack))
           ((eq char ?\))
            (when stack
              (let ((start (pop stack)))
                (when (null stack)
                  (push (cons start (1+ (point))) forms)))))))
        (forward-char 1))
      (nreverse forms))))

(defun selinux-mode--m4-defun-forms ()
  "Return (START . END) ranges of top-level m4 policy forms."
  (save-excursion
    (goto-char (point-min))
    (let ((depth 0)
          (in-form nil)
          (form-start nil)
          forms)
      (while (not (eobp))
        (let* ((line-start (point))
               (line-end (line-end-position))
               (line (buffer-substring-no-properties line-start line-end))
               (delta (selinux-mode--line-block-delta line)))
          (when (and (not in-form)
                     (= depth 0)
                     (string-match-p "\\`[^ \t\n#'};]" line))
            (setq in-form t
                  form-start line-start))
          (setq depth (max 0 (+ depth delta)))
          (when (and in-form (<= depth 0))
            (push (cons form-start line-end) forms)
            (setq in-form nil
                  form-start nil
                  depth 0)))
        (forward-line 1))
      (when in-form
        (push (cons form-start (point-max)) forms))
      (nreverse forms))))

(defun selinux-mode--defun-forms ()
  "Return cached top-level policy form ranges for the current buffer."
  (let* ((extension (downcase (or (selinux-mode--file-extension) "")))
         (key (list (buffer-chars-modified-tick) extension))
         (cache selinux-mode--defun-forms-cache))
    (if (and cache (equal (car cache) key))
        (cdr cache)
      (let ((forms (if (string= extension "cil")
                       (selinux-mode--cil-defun-forms)
                     (selinux-mode--m4-defun-forms))))
        (setq selinux-mode--defun-forms-cache (cons key forms))
        forms))))

(defun selinux-mode-beginning-of-defun (&optional arg)
  "Move to the beginning of the current policy definition.
With prefix argument ARG, move backward ARG times; negative ARG moves
forward to the next definition."
  (interactive "p")
  (let ((arg (or arg 1))
        (forms (selinux-mode--defun-forms))
        success)
    (if (< arg 0)
        (dotimes (_ (- arg))
          (let ((next (cl-find-if
                       (lambda (form) (> (car form) (point)))
                       forms)))
            (if next
                (progn
                  (goto-char (car next))
                  (setq success t))
              (goto-char (point-max))
              (setq success nil))))
      (dotimes (_ arg)
        (let ((current (cl-find-if
                        (lambda (form)
                          (and (< (car form) (point))
                               (<= (point) (cdr form))))
                        forms)))
          (if current
              (progn
                (goto-char (car current))
                (setq success t))
            (let ((previous (cl-find-if
                             (lambda (form) (< (car form) (point)))
                             (reverse forms))))
              (if previous
                  (progn
                    (goto-char (car previous))
                    (setq success t))
                (goto-char (point-min))
                (setq success nil)))))))
    success))

(defun selinux-mode--form-end-for (position forms)
  "Return the end of the form containing or following POSITION in FORMS."
  (let ((current (cl-find-if
                  (lambda (form)
                    (and (<= (car form) position)
                         (< position (cdr form))))
                  forms)))
    (or (cdr current)
        (cdr (cl-find-if (lambda (form) (>= (car form) position)) forms))
        (point-max))))

(defun selinux-mode-end-of-defun (&optional arg)
  "Move to the end of the current policy definition.
With prefix argument ARG, move forward ARG times."
  (interactive "p")
  (let ((arg (or arg 1))
        (forms (selinux-mode--defun-forms)))
    (if (< arg 0)
        (selinux-mode-beginning-of-defun (- arg))
      (dotimes (_ arg)
        (goto-char (selinux-mode--form-end-for (point) forms))))))

(defun selinux-mode-mark-defun (&optional arg)
  "Put mark at end of current policy definition, point at beginning.
Unlike the default `mark-defun', this excludes preceding documentation
comments and understands nested m4/parenthesized blocks."
  (interactive "p")
  (let* ((arg (or arg 1))
         (forms (selinux-mode--defun-forms))
         (count (length forms)))
    (when (zerop count)
      (user-error "No policy definition found"))
    (let* ((base (or (cl-position-if
                      (lambda (form)
                        (and (<= (car form) (point))
                             (<= (point) (cdr form))))
                      forms)
                     (cl-position-if
                      (lambda (form) (>= (car form) (point)))
                      forms)
                     (1- count)))
           (first (if (< arg 0)
                      (max 0 (+ base arg 1))
                    base))
           (last (if (< arg 0)
                     base
                   (min (1- count) (+ base (max 0 (1- arg)))))))
      (let ((start (car (nth first forms)))
            (end (cdr (nth last forms))))
        (push-mark end nil t)
        (goto-char start)))))

(defun selinux-mode--mark-defun-advice (orig &optional arg interactive)
  "Use nested-aware `selinux-mode-mark-defun' in SELinux buffers."
  (if (derived-mode-p 'selinux-mode)
      (selinux-mode-mark-defun arg)
    (funcall orig arg interactive)))

(unless (advice-member-p #'selinux-mode--mark-defun-advice 'mark-defun)
  (advice-add 'mark-defun :around #'selinux-mode--mark-defun-advice))

;;; Indentation

(defconst selinux-mode--block-open-regexp
  (rx (or (seq "(" (* (any " \t")) "`")
          (seq symbol-start (or "ifelse" "ifdef")
               (* (any " \t")) "(")))
  "Regexp matching the opening of a quoted m4 macro block.")

(defconst selinux-mode--block-close-regexp
  (rx "'" (* (any " \t")) ")")
  "Regexp matching the close of a quoted m4 macro block.")

(defun selinux-mode--line-block-delta (line)
  "Return the nesting delta contributed by policy source LINE."
  (let* ((comment (string-match "#" line))
         (text (if comment (substring line 0 comment) line))
         (position 0)
         (delta 0))
    (while (string-match selinux-mode--block-open-regexp text position)
      (setq delta (1+ delta)
            position (match-end 0)))
    (setq position 0)
    (while (string-match selinux-mode--block-close-regexp text position)
      (setq delta (1- delta)
            position (match-end 0)))
    (setq delta (+ delta
                   (cl-count ?\{ text)
                   (- (cl-count ?\} text))))
    delta))

(defun selinux-mode--policy-indentation ()
  "Return the indentation column appropriate for the current line."
  (let ((line-start (line-beginning-position)))
    (save-excursion
      (beginning-of-line)
      (let ((context-start
             (if (looking-at-p "^[^ \t\n'#,}]")
                 line-start
               (when (re-search-backward "^[^ \t\n'#,}]" nil t)
                 (line-beginning-position)))))
        (if (null context-start)
            0
          (let ((depth 0))
            (goto-char context-start)
            (while (< (line-beginning-position) line-start)
              (setq depth
                    (max 0 (+ depth
                              (selinux-mode--line-block-delta
                               (buffer-substring-no-properties
                                (line-beginning-position)
                                (line-end-position))))))
              (forward-line 1))
            (let ((current-line
                   (buffer-substring-no-properties
                    (line-beginning-position) (line-end-position))))
              (when (string-match-p
                     "\\`[ \t]*\\(?:'[ \t]*[,)]\\|,\\|}\\)"
                     current-line)
                (setq depth (max 0 (1- depth)))))
            (* depth selinux-mode-indent-offset)))))))

(defun selinux-mode--cil-indentation ()
  "Return the indentation column for the current CIL line."
  (let* ((ppss (syntax-ppss (line-beginning-position)))
         (depth (car ppss)))
    (when (looking-at-p "[ \t]*\\s)")
      (setq depth (max 0 (1- depth))))
    (* depth selinux-mode-cil-indent-offset)))

(defun selinux-mode--setup-indentation ()
  "Configure indentation variables according to the file type."
  (let ((extension (downcase (or (selinux-mode--file-extension) ""))))
    (cond
     ((string= extension "fc")
      ;; File-context lines are never indented.
      (setq-local indent-tabs-mode nil))
     ((string= extension "cil")
      ;; CIL uses spaces, 4 columns per paren nesting level.
      (setq-local indent-tabs-mode nil))
     (t
      ;; Refpolicy m4 files use hard tabs, one per 8-column level.
      (setq-local indent-tabs-mode t)
      (setq-local tab-width 8)))))

(defun selinux-mode-indent-line ()
  "Indent the current line according to SELinux policy syntax."
  (interactive)
  (let ((extension (downcase (or (selinux-mode--file-extension) ""))))
    ;; File-context lines are not indented at all.
    (unless (string= extension "fc")
      (let ((indent (if (string= extension "cil")
                        (selinux-mode--cil-indentation)
                      (selinux-mode--policy-indentation))))
        (if (<= (current-column) (current-indentation))
            (indent-line-to indent)
          (save-excursion
            (indent-line-to indent)))))))

;;;###autoload
(defun selinux-mode-completion-at-point ()
  "Completion-at-point function for SELinux policy definitions."
  (when-let* ((context (selinux-mode--completion-bounds)))
    (pcase-let ((`(,start ,end ,kind ,kind-prefix) context))
      (let ((candidates (selinux-mode--completion-candidate-names kind)))
        (list start end
              (selinux-mode--completion-table-for-kind kind candidates)
              :exclusive 'no
              :company-prefix-length t
              :exit-function
              (lambda (candidate status)
                (selinux-mode--completion-exit candidate status kind-prefix))
              :affixation-function
              (lambda (candidates)
                (selinux-mode--capf-affixation candidates kind))
              :annotation-function
              (lambda (candidate)
                (selinux-mode--capf-annotation candidate kind))
              :company-doc-buffer
              (lambda (candidate)
                (selinux-mode--doc-buffer candidate kind)))))))

;;; Mode definition

;;; Describe symbol and cache information

(defun selinux-mode--describe-symbol-buffer (symbol)
  "Return a buffer describing SELinux policy SYMBOL."
  (let* ((name (string-trim (or symbol "")))
         (buffer (get-buffer-create
                  (format "*selinux-mode-describe: %s*" name)))
         (info (selinux-mode--policy-info))
         (policy-kinds
          (cl-loop for entry in selinux-mode--policy-info-kind-keys
                   when (gethash name (plist-get info (cdr entry)))
                   collect (car entry)))
         (declaration-entries
          (delete-dups
           (append
            (gethash name (selinux-mode--local-type-table-fast))
            (gethash name (selinux-mode--refpolicy-type-table-fast)))))
         (entries (append (selinux-mode-interface-entries name)
                          declaration-entries))
         (boolean-entry (selinux-mode--local-boolean-entry name))
         (entry-kinds (delete-dups
                       (mapcar #'selinux-mode-entry-kind entries)))
         (kinds (delete-dups
                 (append policy-kinds entry-kinds
                         (when (selinux-mode--local-type-entry name)
                           (list "type"))
                         (when boolean-entry
                           (list "boolean")))))
         (lines nil))
    (cl-flet ((add (fmt &rest args)
                (push (apply #'format fmt args) lines)))
      (add "SELinux symbol: %s\n" name)
      (add "%s\n\n" (make-string (+ 16 (length name)) ?=))
      (add "Kinds: %s\n\n"
           (if kinds (mapconcat #'identity kinds ", ") "(unknown)"))
      ;; Declarations.
      (add "Declarations:\n")
      (let ((count 0)
            (seen (make-hash-table :test #'equal)))
        (dolist (entry entries)
          (let ((file (selinux-mode-entry-file entry))
                (line (selinux-mode-entry-line entry)))
            (when file
              (puthash (format "%s:%d" file line) t seen)
              (add "  %-12s %s:%d\n"
                   (selinux-mode-entry-kind entry)
                   (abbreviate-file-name file)
                   line)
              (setq count (1+ count)))))
        (when boolean-entry
          (let* ((file (selinux-mode-entry-file boolean-entry))
                 (line (selinux-mode-entry-line boolean-entry))
                 (key (format "%s:%d" file line)))
            (unless (gethash key seen)
              (puthash key t seen)
              (add "  %-12s %s:%d\n"
                   "boolean"
                   (abbreviate-file-name file)
                   line)
              (setq count (1+ count)))))
        (dolist (item (selinux-mode--xref-source-definitions
                       name
                       (when (= (length policy-kinds) 1)
                         (car policy-kinds))))
          (let ((location (xref-item-location item)))
            (when (xref-file-location-p location)
              (let* ((file (xref-file-location-file location))
                     (line (xref-file-location-line location))
                     (key (format "%s:%d" file line)))
                (unless (gethash key seen)
                  (puthash key t seen)
                  (add "  %-12s %s:%d\n"
                       "source"
                       (abbreviate-file-name file)
                       line)
                  (setq count (1+ count)))))))
        (when-let* ((declaration
                     (selinux-mode--local-type-declaration name)))
          (let* ((file (selinux-mode-entry-file declaration))
                 (line (selinux-mode-entry-line declaration))
                 (key (format "%s:%d" file line)))
            (unless (gethash key seen)
              (puthash key t seen)
              (add "  %-12s %s:%d\n"
                   "type"
                   (abbreviate-file-name file)
                   line)
              (setq count (1+ count)))))
        (when (zerop count)
          (add "  (none found)\n")))
      (add "\n")
      ;; Module metadata.
      (when-let* ((module
                   (selinux-mode--module-info-for-entries entries)))
        (add "Module:\n")
        (add "  %s%s\n"
             (plist-get module :module)
             (if-let* ((status (plist-get module :status)))
                 (format " (%s)" status)
               ""))
        (when-let* ((layer (plist-get module :layer)))
          (add "  Layer: %s\n" layer))
        (when (plist-get module :required)
          (add "  Required in base\n"))
        (when-let* ((description (plist-get module :description)))
          (unless (string-empty-p description)
            (add "  %s\n" description)))
        (add "\n"))
      ;; Boolean default value from refpolicy booleans.conf.
      (when-let* ((default
                   (and (member "boolean" kinds)
                        (selinux-mode--boolean-default name))))
        (add "Boolean default: %s\n\n" default))
      ;; Policy information.
      (when policy-kinds
        (add "Policy info:\n")
        (dolist (kind policy-kinds)
          (add "  %s: %s\n"
               kind
               (selinux-mode--policy-info-description name kind)))
        (when (member "permission" policy-kinds)
          (when-let* ((classes (selinux-mode--permission-classes name)))
            (add "  Supported by classes: %s\n"
                 (mapconcat #'identity classes ", ")))
          (when-let* ((owners (selinux-mode--permission-owners name)))
            (add "  Declared by: %s\n"
                 (mapconcat #'identity owners ", "))))
        (when (member "class" policy-kinds)
          (let (class-permissions)
            (dolist (permission
                     (selinux-mode--policy-info-names "permission"))
              (when (member name
                            (selinux-mode--permission-classes permission))
                (push permission class-permissions)))
            (when class-permissions
              (add "  Permissions: %s\n"
                   (mapconcat #'identity
                              (sort class-permissions #'string<)
                              ", ")))))
        (add "\n"))
      ;; Documentation from include entries.
      (let ((documented nil))
        (dolist (entry (delq nil (append entries (list boolean-entry))))
          (when-let* ((documentation
                       (selinux-mode--entry-documentation entry)))
            (unless documented
              (add "Documentation:\n")
              (setq documented t))
            (add "%s\n\n" documentation)))
        (dolist (entry entries)
          (when-let* ((expansion
                       (and (member (selinux-mode-entry-kind entry)
                                    '("perms" "class-set"))
                            (selinux-mode--set-expansion-raw
                             (selinux-mode-entry-definition entry)))))
            (add "%s expansion:\n%s\n\n"
                 (selinux-mode-entry-kind entry)
                 expansion))))
      ;; File contexts.
      (when-let* ((regexes (selinux-mode--local-type-fc-regexes name)))
        (add "File contexts:\n")
        (dolist (regex regexes)
          (add "  %s\n" regex))
        (add "\n")))
    (let ((text (selinux-mode--wrap-doc-lines
                 (mapconcat #'identity (nreverse lines) ""))))
      (with-current-buffer buffer
        (let ((inhibit-read-only t))
          (erase-buffer)
          (insert text)
          (goto-char (point-min)))
        (special-mode)))
    buffer))

;;;###autoload
(defun selinux-mode-describe-symbol (symbol)
  "Display detailed information about SELinux policy SYMBOL."
  (interactive
   (let* ((default (or (selinux-mode--xref-identifier-at-point)
                       (thing-at-point 'symbol t)))
          (input (completing-read
                  (if default
                      (format "Describe SELinux symbol (default %s): " default)
                    "Describe SELinux symbol: ")
                  (selinux-mode--all-symbol-names)
                  nil nil nil nil default)))
     (list (if (string-empty-p input) default input))))
  (unless (and symbol (not (string-empty-p symbol)))
    (user-error "No SELinux symbol specified"))
  (pop-to-buffer (selinux-mode--describe-symbol-buffer symbol)))

(defun selinux-mode--cache-summary-string (cache)
  "Return a one-line summary of CACHE."
  (if (and cache
           (or (listp (plist-get cache :files)))
           (hash-table-p (plist-get cache :table)))
      (format "%d files, %d symbols, dirty=%s, last checked=%s"
              (length (plist-get cache :files))
              (hash-table-count (plist-get cache :table))
              (if (plist-get cache :dirty) "yes" "no")
              (if-let* ((time (plist-get cache :last-check)))
                  (format-time-string "%Y-%m-%d %H:%M:%S" time)
                "never"))
    "not loaded"))

(defun selinux-mode--cache-info-buffer ()
  "Return a buffer with SELinux mode configuration and cache status."
  (let* ((buffer (get-buffer-create "*selinux-mode-cache-info*"))
         (cache-directory (expand-file-name selinux-mode-cache-directory))
         (index-file (expand-file-name "index-cache.json" cache-directory))
         (seinfo-file (expand-file-name "seinfo-cache.json" cache-directory))
         (refpolicy-cache-file
          (expand-file-name "refpolicy-declarations-cache.json"
                            cache-directory))
         (index (selinux-mode--index))
         (info (selinux-mode--policy-info))
         (lines nil))
    (cl-flet ((add (fmt &rest args)
                (push (apply #'format fmt args) lines)))
      (add "SELinux mode cache information\n")
      (add "==============================\n\n")
      (add "Include directories: %s\n"
           (selinux-mode--format-source-directories
            (selinux-mode--include-directories)))
      (add "Refpolicy directories: %s\n"
           (selinux-mode--format-source-directories
            (selinux-mode--refpolicy-directories)))
      (add "Installed context directories: %s\n"
           (selinux-mode--format-source-directories
            (selinux-mode--installed-context-directories)))
      (add "Installed context files: %s\n"
           (selinux-mode--format-source-directories
            (selinux-mode--installed-context-files)))
      (add "Cache directory: %s\n" cache-directory)
      (add "Index cache file: %s (%s)\n"
           index-file (if (file-readable-p index-file) "present" "missing"))
      (add "Seinfo cache file: %s (%s)\n"
           seinfo-file (if (file-readable-p seinfo-file) "present" "missing"))
      (add "Refpolicy declarations cache file: %s (%s)\n"
           refpolicy-cache-file
           (if (file-readable-p refpolicy-cache-file)
               "present" "missing"))
      (add "External change check interval: %s\n\n"
           (if selinux-mode-external-change-check-interval
               (format "%s seconds"
                       selinux-mode-external-change-check-interval)
             "disabled"))
      (add "Index: %d definition names\n"
           (if (hash-table-p index) (hash-table-count index) 0))
      (add "Policy info: policy file %s\n"
           (or (plist-get info :policy-file) "(unknown)"))
      (add "  types=%d attributes=%d roles=%d users=%d booleans=%d classes=%d permissions=%d\n\n"
           (hash-table-count (plist-get info :types))
           (hash-table-count (plist-get info :attributes))
           (hash-table-count (plist-get info :roles))
           (hash-table-count (plist-get info :users))
           (hash-table-count (plist-get info :booleans))
           (hash-table-count (plist-get info :classes))
           (hash-table-count (plist-get info :permissions)))
      (add "Project caches (current scope):\n")
      (add "  types: %s\n"
           (selinux-mode--cache-summary-string
            selinux-mode--local-types-cache))
      (add "  file contexts: %s\n\n"
           (selinux-mode--cache-summary-string
            selinux-mode--fc-regex-cache))
      (add "Shared caches:\n")
      (add "  refpolicy types: %s\n"
           (selinux-mode--cache-summary-string
            selinux-mode--refpolicy-types-cache))
      (add "  shared file contexts: %s\n"
           (selinux-mode--cache-summary-string
            selinux-mode--shared-fc-regex-cache)))
    (let ((text (selinux-mode--wrap-doc-lines
                 (mapconcat #'identity (nreverse lines) ""))))
      (with-current-buffer buffer
        (let ((inhibit-read-only t))
          (erase-buffer)
          (insert text)
          (goto-char (point-min)))
        (special-mode)))
    buffer))

;;;###autoload
(defun selinux-mode-cache-info ()
  "Display SELinux mode configuration and cache status."
  (interactive)
  (pop-to-buffer (selinux-mode--cache-info-buffer)))

(defun selinux-mode--file-extension ()
  "Return the extension of the current buffer's file, if any."
  (when-let* ((file (buffer-file-name)))
    (file-name-extension file)))

;;;###autoload
(define-derived-mode selinux-mode prog-mode "SELinux"
  "Major mode for editing SELinux policy source files.

Supports reference policy `.te', `.if', `.spt' files, plus `.fc'
file-context files and `.cil' files with basic highlighting, completion,
eldoc, xref, imenu, indentation, and defun navigation."
  (setq-local comment-start "# ")
  (setq-local comment-end "")
  (setq-local comment-start-skip "#+\\s-*")
  (setq-local comment-use-syntax t)
  (setq-local indent-line-function #'selinux-mode-indent-line)
  (setq-local beginning-of-defun-function #'selinux-mode-beginning-of-defun)
  (setq-local end-of-defun-function #'selinux-mode-end-of-defun)
  (setq-local imenu-create-index-function #'selinux-mode-imenu-create-index)
  (pcase (selinux-mode--file-extension)
    ("fc"
     (set-syntax-table selinux-mode-syntax-table)
     (setq-local font-lock-defaults
                 selinux-mode-fc-font-lock-defaults))
    ("cil"
     (set-syntax-table selinux-mode-cil-syntax-table)
     (setq-local comment-start "; ")
     (setq-local comment-start-skip ";+\\s-*")
     (setq-local font-lock-defaults
                 selinux-mode-cil-font-lock-defaults))
    (_
     (set-syntax-table selinux-mode-syntax-table)
     (setq-local font-lock-defaults
                 selinux-mode-policy-font-lock-defaults)))
  (selinux-mode--preload-policy-data)
  (add-hook 'completion-at-point-functions
            #'selinux-mode-completion-at-point nil t)
  (add-hook 'xref-backend-functions
            #'selinux-mode--xref-backend nil t)
  (add-hook 'eldoc-documentation-functions
            #'selinux-mode--eldoc-documentation nil t)
  (add-hook 'after-save-hook
            #'selinux-mode--invalidate-local-types nil t)
  (add-hook 'after-save-hook
            #'selinux-mode--invalidate-fc-regex-cache nil t)
  (add-hook 'after-change-functions
            #'selinux-mode--after-change nil t)
  (add-hook 'xref-after-jump-hook
            #'selinux-mode--xref-report-symbol-kind nil t)
  (add-hook 'selinux-mode-hook
            #'selinux-mode--setup-indentation nil t)
  (when (fboundp 'eldoc-mode)
    (eldoc-mode 1))
  (selinux-mode--maybe-offer-refpolicy-download))

;;;###autoload
(dolist (extension '("te" "if" "spt" "fc" "cil"))
  (add-to-list 'auto-mode-alist
               (cons (concat "\\." extension "\\'") 'selinux-mode)))

;;;###autoload
(add-to-list 'auto-mode-alist
             (cons (concat "/\\(?:policy/\\(?:flask/\\)?\\)?"
                           "\\(?:security_classes\\|access_vectors\\|"
                           "initial_sids\\|global_booleans\\|global_tunables\\|"
                           "policy_capabilities\\|context_defaults\\|"
                           "constraints\\|mls\\|mcs\\|users\\|"
                           "booleans\\.conf\\|modules\\.conf\\)\\'")
                   'selinux-mode))

;;;###autoload
(add-to-list 'magic-mode-alist
             '("\\`\\(?:[ \t]*#[^\n]*\n[ \t]*\\)*\\(?:policy_module\\|module\\)(" . selinux-mode))

(provide 'selinux-mode)

;;; selinux-mode.el ends here
