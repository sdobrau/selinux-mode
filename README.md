# selinux-mode

Major mode for editing SELinux policy sources (`.te`, `.if`, `.spt`, `.fc`,
`.cil`) in Emacs.

## Features

- Font-lock for policy keywords, declarations, interfaces/macros, permission
  and class sets, `.fc` contexts, and CIL forms.
- Kind-prefixed completion at point, including class-position and post-class
  permission-list completion.
- `typebounds` parent/child declaration parsing for completion, xref, and imenu.
- Eldoc and documentation popups for interfaces, macros, sets, permissions,
  classes, attributes, roles, users, booleans, and types.
- Xref integration: `M-.` definitions, `M-?` references, `M-,` back, plus
  `selinux-mode-find-definition` to prompt from all symbols.
- Consult kind narrowing in the xref/find-definition prompt when Consult is
  installed; falls back to colon-prefix completion otherwise.
- Imenu, `beginning-of-defun`/`end-of-defun`, `mark-defun`, and indentation:
  hard tabs for m4 policy (`.te`/`.if`/`.spt`) and no indentation for `.fc`,
  matching refpolicy; CIL uses 4 spaces per paren level as this mode's
  convention (refpolicy's own CIL examples vary).
- `selinux-mode-describe-symbol`, `selinux-mode-cache-info`, and
  `selinux-mode-refresh-cache`.
- Persistent caches with asynchronous/chunked warming: interface index,
  policy symbol data, and refpolicy declaration cache.
- Cache writes use unique temporary files and advisory lock files so
  multiple Emacs instances do not corrupt each other's cache files.
- Cache payloads are persisted as JSON via built-in `json-serialize` /
  `json-parse-buffer` using string-key hash tables (no Lisp reader, symbol
  interning, or reader object construction), with schema validation and
  file/string size limits; invalid caches are ignored and rebuilt.
- Works without `seinfo`: derives classes, permissions, attributes, roles,
  users, types, booleans, SIDs, policycaps, and CIL class/common declarations
  from the configured refpolicy source tree.
- Auto-enables for refpolicy config files (`policy/users`,
  `booleans.conf`, `initial_sids`, `policy_capabilities`, `constraints`,
  `mls`, `mcs`, `modules.conf`, FLASK files).
- Highlights security contexts (`user:role:type:level`) and constraint/MLS
  expression keywords in policy files; `describe-symbol` shows module
  layer/status/description from `modules.conf` and boolean defaults from
  `booleans.conf`.
- `selinux-mode-download-refpolicy` can clone SELinux refpolicy and configure
  it as policy data. Interactive sessions offer this when reference data is
  missing (disable with `selinux-mode-offer-refpolicy-download` in
  daemon/automation setups).

Statement-position/keyword-value completion (e.g. `default_*` argument slots)
is intentionally out of scope.

## Kind prefixes

Completion supports `kind:` prefixes, e.g. `t:init_t`. When Consult is
available, typing a kind prefix followed by `SPC` in the `M-.` or
`selinux-mode-find-definition` prompt narrows candidates to that kind; `DEL`
or `<<` widens again.

| Kind            | Completion prefixes  | Consult narrowing          |
|-----------------|----------------------|----------------------------|
| Interface       | `interface:` / `i:`  | `interface SPC` / `i SPC`  |
| Macro           | `macro:` / `m:`      | `macro SPC` / `m SPC`      |
| Permission set  | `perms:` / `ps:`     | `perms SPC` / `ps SPC`     |
| Class set       | `class-set:` / `cs:` | `class-set SPC` / `cs SPC` |
| Type            | `type:` / `t:`       | `type SPC` / `t SPC`       |
| Attribute       | `attribute:` / `a:`  | `attribute SPC` / `a SPC`  |
| Role            | `role:` / `r:`       | `role SPC` / `r SPC`       |
| User            | `user:` / `u:`       | `user SPC` / `u SPC`       |
| Boolean/tunable | `boolean:` / `b:`    | `boolean SPC` / `b SPC`    |
| SID             | `sid:` / `s:`        | `sid SPC` / `s SPC`        |
| Policy capability | `policycap:` / `pc:` | `policycap SPC` / `pc SPC` |
| Class           | `class:` / `c:`      | `class SPC` / `c SPC`      |
| Permission      | `permission:` / `p:` | `permission SPC` / `p SPC` |

## Requirements

- **Emacs 29.1 or newer** (`Package-Requires` in `selinux-mode.el`).
- **Built-in JSON support** (`json-serialize` / `json-parse-buffer`, normally
  available with Emacs's libjansson support) for disk caches.
- **Optional `consult`** for kind narrowing in the xref prompt.
- **Optional `seinfo`** for installed-policy symbol data; without it,
  refpolicy source extraction is used.
- **Optional `git`** for `selinux-mode-download-refpolicy`.

## Cask

```elisp
(source gnu)
(source melpa)

(package-file "selinux-mode.el")

(files "selinux-mode.el"
       "README.md")

(development
 (depends-on "consult"))
```

```sh
cask install
```

Basic setup:

```elisp
(add-to-list 'load-path "~/.emacs.d/lib/selinux-mode")
(require 'selinux-mode)
```

## Tests

The ERT suite is self-contained (creates temporary fixtures; no examples
directory needed).

```sh
cask emacs --batch -L . -f batch-byte-compile selinux-mode.el
cask emacs --batch -L . -l selinux-mode-test.el -f ert-run-tests-batch-and-exit
```
