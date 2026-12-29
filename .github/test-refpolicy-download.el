;;; test-refpolicy-download.el --- Live refpolicy download smoke test -*- lexical-binding: t; -*-

;;; Commentary:
;; Exercises `selinux-mode-download-refpolicy' against the real Git
;; repository and verifies that the downloaded tree is configured.

;;; Code:

(require 'selinux-mode)

(let* ((base (or (getenv "RUNNER_TEMP") temporary-file-directory))
       (user-dir (expand-file-name "selinux-mode-ci/" base))
       (cache-dir (expand-file-name "cache/" user-dir))
       (target (expand-file-name "refpolicy/" user-dir))
       (deadline (+ (float-time) 180))
       configured)
  (ignore-errors (delete-directory user-dir t))
  (make-directory cache-dir t)
  (setq user-emacs-directory user-dir
        custom-file (expand-file-name "custom.el" user-dir)
        selinux-mode-cache-directory cache-dir
        selinux-mode-include-directory nil
        selinux-mode-refpolicy-directory nil
        selinux-mode-async-load nil
        selinux-mode-use-seinfo nil
        selinux-mode-offer-refpolicy-download nil
        selinux-mode-external-change-check-interval nil)
  (selinux-mode-download-refpolicy target)
  (while (and (< (float-time) deadline)
              (not (setq configured
                         (and (stringp selinux-mode-refpolicy-directory)
                              (equal (expand-file-name
                                      selinux-mode-refpolicy-directory)
                                     (directory-file-name
                                      (expand-file-name target)))
                              (file-exists-p
                               (expand-file-name
                                "policy/modules/kernel/kernel.te"
                                target))))))
    (accept-process-output nil 0.5))
  (unless configured
    (princ "Refpolicy download or configuration failed/timed out\n")
    (kill-emacs 1))
  (princ (format "Refpolicy downloaded and configured at %s\n"
                 selinux-mode-refpolicy-directory)))

;;; test-refpolicy-download.el ends here
