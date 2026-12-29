# Manual test checklist for selinux-mode

Automated tests live in `selinux-mode-test.el` (`make test` / `make check`).
Use this checklist for interactive/UI behavior that batch ERT does not cover.

After updating: reload `~/.emacs.d/lib/selinux-mode/selinux-mode.el` (or restart
Emacs) and run `M-x selinux-mode-refresh-cache`.

## Completion UI

- [x] Open a `.te` file. Type `t:` (`t:foo`), `i:`, `m:`, `ps:`, `cs:`, `a:`,
      `r:`, `u:`, `b:`, `c:`, `p:` and verify only that kind appears.
- [x] Check annotations show `file:line` for include-index entries and doc
      popup shows documentation + definition.
- [x] Verify docs popup and echo/eldoc lines are wrapped at <= 78 columns.
- [x] In a policy rule, type `allow foo_t bar_t:file ` and check only `file`
      permissions plus permission/class sets appear (`relabelfrom`/`read`,
      not `quotaget`/`mount`).
- [x] In a policy rule, type `allow foo_t bar_t:` / point inside the class
      token (`bar_t:file`) and verify only classes and class sets are offered
      (`c:`/`cs:`); other explicit kind prefixes produce no candidates.
- [x] Test Consult kind narrowing in the `M-.` prompt and
      `M-x selinux-mode-find-definition`: type a kind prefix followed by
      `SPC` (e.g. `i SPC`, `t SPC`, `ps SPC`, `cs SPC`, `c SPC`, `p SPC`);
      verify the narrowing indicator appears and `DEL` / `<<` widens again.
- [x] Test multi-line permission block:
      ```selinux
      allow foo_t bar_t:file {
          re
      ```
      and multi-line `class file { ... }`: completion should stay class-filtered.
- [x] Test completion inside comments (`# ...`, CIL `; ...`) does not pop up.
- [x] In a `.fc` file, complete after `gen_context(system_u:object_r:foo` and
      verify type completion is not hijacked by the `r:` shorthand.
- [x] In a `.cil` file, verify type/class/permission completion and kind
      prefixes work; verify `;` comments suppress completion.
- [x] Verify custom additions to `selinux-mode-kind-shorthands` /
      `selinux-mode-kind-prefixes` survive reload and work.
- [x] Test boolean/tunable completion (`b:`), eldoc, doc popup, and `M-.`
      for both a module `.te` boolean and a global boolean/tunable from
      `policy/global_booleans` / `policy/global_tunables`; verify the
      `## <desc>` documentation and declaration location are shown.

## Eldoc / documentation

- [x] Hover/report eldoc on interface, macro, permission set,
      class set, permission, attribute, role, user, boolean, and class.
- [x] Verify long permission docs and long permission/class-set expansions wrap
      at 78 columns (not truncated/overflowing).
- [x] Verify interface docs from `##` comments include `<summary>`, `<param>`,
      lists, `<required>`, and preserved code-example line breaks.
- [x] Check doc popup (`describe`/metadata) stays readable for long docs and
      that document buffers are read-only.

## Xref / navigation

- [x] `M-.` on interface/macro jumps to include definition.
- [x] `M-.` on type/attribute/role/user/boolean/class jumps to declaration
      (or `.fc` context where appropriate).
- [x] `M-.` on an object class (e.g. `file` in `allow ...:file`) jumps to
      `policy/flask/security_classes` / `access_vectors` class declarations.
- [x] `M-.` on `gen_require` / `require` symbol with no real declaration falls
      back to the require declaration.
- [x] `M-.` identifier prompt (`xref-find-definitions`) offers interfaces,
      local types, attributes, roles, users, booleans, classes, permissions.
- [x] `M-?` references works across project/refpolicy/include, includes
      unsaved current-buffer edits, and skips `#` / `;` comments.
- [x] `M-,` xref go-back works after jumps.
- [x] CIL `M-.` and `M-?` work; `.fc` type `M-.` finds declaration/context.

## Imenu / defun

- [x] Open test `.te`, `.if`, `.spt`, `.fc`, `.cil` files and check
      `M-x imenu` / `consult-imenu` categories and entries (singular category
      names; required-only symbols excluded).
- [x] Verify `C-M-a` / `C-M-e` (beginning/end-of-defun) moves through top-level
      forms, including `attribute`, and repeated `end-of-defun` advances.
- [x] Check `mark-defun` selects the expected interface/form.
- [x] Verify CIL defun navigation over `(type ...)`, `(role ...)`, etc.

## Indentation

- [x] Open test `.te`, `.if`, `.spt`, `.cil`, `.fc` files; run
      `indent-region` (`C-x h C-M-\`) and/or press `TAB` on the misindented
      lines.
- [x] Verify `.te`/`.if`/`.spt` use tabs, one per level, `tab-width` 8.
- [x] Verify `.cil` uses 4 spaces per paren level and closing parens align.
- [x] Verify `.fc` lines are not indented at all.
- [x] Test comment lines inside nested blocks and `ifdef`/`ifelse` branches.
- [x] Check point stays on the code line when indenting a line with point after
      the code.

## Caches / commands

- [x] Run `M-x selinux-mode-cache-info`; verify directories, cache files,
      index/policy-info counts, project/shared cache status, and dirty flags.
- [x] Run `M-x selinux-mode-describe-symbol` on type, interface, permission,
      permission set, class, and unknown symbol; check locations, docs,
      support classes/owners, expansions, and `.fc` regexes.
- [x] Edit and save a project `.te`/`.fc`, then a refpolicy `.te`/`.fc`;
      verify completions/eldoc/xref pick up changes without a manual refresh.
- [x] Modify a file externally (outside Emacs) while visiting it unmodified;
      after the configured interval, verify updates appear and no long pause.
- [x] Switch between two projects and verify refpolicy/shared `.fc` caches do
      not cause repeated long scans.
- [x] Test `M-x selinux-mode-refresh-cache` from a real project (with `seinfo`
      installed) and check messages/progress and resulting cache files.
- [x] Run concurrent Emacs instances writing the same cache directory and
      verify the resulting cache is valid with no leftover `.tmp-`/`.lock`
      files.
- [x] Feed malicious cache `.json` payloads (invalid JSON, trailing data,
      non-object shapes, missing/extra keys, wrong kinds/field types,
      oversized files/strings) and verify they are rejected without
      evaluation or symbol interning.

## Mode / integration / performance

- [x] Open `.te`, `.if`, `.spt`, `.fc`, `.cil` files and verify correct major
      mode, font-lock faces, comment syntax, and indentation conventions.
- [x] Open an extensionless file starting with comments + `policy_module(`
      and check `magic-mode-alist` activates `selinux-mode`.
- [x] Check font-lock on `.fc` paths/contexts and CIL declarations/rules.
- [x] Measure first-load and warm-load completion/eldoc/xref responsiveness in
      a large refpolicy checkout; report any noticeable UI stalls.

## Source-derived policy info (without seinfo) / download

- [x] With a configured refpolicy checkout and no `seinfo` (temporarily hide
      the executable / use a restricted `PATH`, or set
      `(setq selinux-mode-use-seinfo nil)`), clear `seinfo-cache.json` if
      present, reload, and wait for the background declaration warm. Verify
      `t:`, `b:`, `a:`, `r:`, `u:`, `c:`, `p:`, class-position completion,
      and post-class permission completion all work and show docs/locations.
- [x] Verify `selinux-mode-use-seinfo nil` ignores an otherwise valid
      `seinfo-cache.json` and uses refpolicy source instead.
- [x] Verify source-derived font-lock faces for classes, permissions,
      attributes, roles, users, types, and booleans, and check `M-.` +
      `selinux-mode-describe-symbol` on those symbols (including permission
      support classes/owners).
- [x] Verify no long UI pause while refpolicy warms/validates in the background
      and that newly available attribute/role/user/type/boolean candidates
      appear after warm without running `selinux-mode-refresh-cache`.
- [x] Edit and save `policy/flask/security_classes` / `access_vectors` (add a
      class, permission, or inheritance) and a `.te` file adding an attribute,
      role, or `gen_user`; after the external-change interval/background
      validation, verify completion/eldoc/font-lock pick up the changes.
- [x] Open a CIL file with `(type)`, `(typealias)`, `(attribute)`, `(role)`,
      `(user)`, `(boolean)`, `(tunable)` declarations without `seinfo`; verify
      those kinds complete and classify correctly. Note that CIL
      `(class ...)` / `(common ...)` declarations are not extracted yet.
- [x] With no refpolicy and no `seinfo`, verify project-local
      `attribute`/`role`/`user`/`type`/`boolean` declarations still complete
      and show doc popups; classes/permissions should be empty rather than
      erroring.
- [x] Test the missing-policy download offer on a clean config (no include,
      refpolicy, or installed context data): open a `.te` file, accept the
      offer, choose an empty/new directory, and verify the async git clone
      completes without blocking Emacs, configures/persists the directories,
      and warms/indexes in the background. Also test declining the offer
      (should not ask again that session), `M-x
      selinux-mode-download-refpolicy` manually, and choosing a non-empty
      non-refpolicy directory (should error).

## Refpolicy config files, CIL classes, contexts, module metadata

- [x] Open refpolicy `policy/users`, `policy/booleans.conf`,
      `policy/flask/initial_sids`, `policy/policy_capabilities`,
      `policy/constraints`, `policy/mls`, `policy/mcs`,
      `policy/modules.conf`, and `policy/flask/security_classes` /
      `access_vectors`; verify `selinux-mode` activates automatically.
- [x] Without `seinfo`, verify `u:` includes users from `policy/users`
      (`system_u`, `staff_u`, `root`, etc.), and that boolean docs/eldoc/
      `describe-symbol` show default values from `policy/booleans.conf`.
- [x] Test `pc:`/`policycap:` and `s:`/`sid:` kind-prefixed completion and
      Consult narrowing with `pc SPC`/`sid SPC` in `M-.` and
      `selinux-mode-find-definition`.
- [x] Test `M-.` and `selinux-mode-describe-symbol` on a SID, a policycap,
      a typebounds parent/child, and a CIL `(class ...)` / `(common ...)`.
- [x] Open a CIL file with `common`, `class`, `classcommon`, `classpermission`,
      and `classpermissionset`; verify class/permission completion, `ps:`
      completion/doc for CIL classpermission sets, and that comments/strings
      containing fake `(class ...)` forms are ignored.
- [x] Test standard `typebounds parent child, child2;` and CIL
      `(typebounds parent child)`: parent+children appear in `t:` completion,
      imenu Type entries, and `M-.` xref definitions.
- [x] Run `selinux-mode-describe-symbol` on a symbol from a refpolicy module
      and verify the `Module:` section shows module name/status, layer,
      `Required in base`, and description from `policy/modules.conf`.
- [x] Visually check font-lock in policy files for security contexts
      (`user:role:type:level`) and constraint/MLS expressions (`u1`, `r1`,
      `l1`, `dom`, `domby`, `incomp`, `and`, `or`, `not`) in `.te` and
      `policy/constraints`/`mls`/`mcs`.
