;;; agent-log.el --- Browse AI coding agent session logs  -*- lexical-binding: t; -*-

;; Copyright (C) 2026  Pablo Stafforini

;; Author: Pablo Stafforini
;; URL: https://github.com/benthamite/agent-log
;; Version: 0.5.0
;; Package-Requires: ((emacs "29.1") (agent-transcript "0.1.0") (markdown-mode "2.6") (transient "0.13.3"))
;; Keywords: tools

;; This file is NOT part of GNU Emacs.

;; This program is free software; you can redistribute it and/or modify
;; it under the terms of the GNU General Public License as published by
;; the Free Software Foundation, either version 3 of the License, or
;; (at your option) any later version.

;; This program is distributed in the hope that it will be useful,
;; but WITHOUT ANY WARRANTY; without even the implied warranty of
;; MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
;; GNU General Public License for more details.

;; You should have received a copy of the GNU General Public License
;; along with this program.  If not, see <https://www.gnu.org/licenses/>.

;;; Commentary:

;; Browse and render AI coding agent session logs stored as JSONL files.
;; Supports multiple backends (Claude Code, Codex, etc.) via a generic
;; interface.  Maintains a mirror directory of pre-rendered Markdown
;; files so that standard tools (consult-ripgrep, Dired, grep) work
;; natively on readable content.
;;
;; Entry points:
;;   `agent-log-browse-sessions'    - pick a session from history
;;   `agent-log-open-latest'        - open the most recent session
;;   `agent-log-open-current-session'  - open log for session in current buffer
;;   `agent-log-open-directory'     - browse rendered files in Dired
;;   `agent-log-open-file'          - open a specific JSONL file
;;   `agent-log-resume-session'     - resume session in the coding agent
;;   `agent-log-sync-sessions'           - render all unrendered/stale sessions

;;; Code:

(require 'cl-lib)
(require 'seq)
(require 'json)
(require 'filenotify)
(require 'outline)
(require 'timer)
(require 'markdown-mode)
(require 'transient)
(require 'agent-transcript)

;;;;; Soft dependency: gptel (for session summaries)

(defvar gptel-backend)
(defvar gptel-model)
(defvar gptel-use-tools)
(defvar gptel--known-backends)
(declare-function gptel-request "gptel")
(declare-function gptel--get-api-key "gptel-request")
(declare-function gptel-get-backend "gptel")
(declare-function gptel-backend-name "gptel")
(declare-function gptel-backend-host "gptel")
(declare-function gptel-backend-protocol "gptel")
(declare-function gptel-backend-endpoint "gptel")
(declare-function gptel-backend-header "gptel")
(declare-function gptel-backend-key "gptel")
(declare-function gptel-backend-models "gptel")
(declare-function gptel-backend-stream "gptel")
(declare-function gptel-backend-curl-args "gptel")
(declare-function gptel-backend-request-params "gptel")
(declare-function gptel-plus-compute-cost "gptel-plus")

;;;;; Backend framework

(cl-defstruct (agent-log-backend (:constructor nil)
                                  (:copier nil))
  "Base type for agent-log backends.
Each backend represents an AI coding agent (Claude Code, Codex, etc.)
and knows how to discover sessions, parse JSONL entries, and render
conversations."
  (name nil :type string :documentation "Display name, e.g. \"Claude Code\".")
  (key nil :type symbol :documentation "Backend key, e.g. `claude-code'.")
  (directory nil :type string :documentation "Root configuration directory.")
  (rendered-directory nil :type string
                      :documentation "Where rendered Markdown files go.")
  (icon-svg nil :type (or string null)
            :documentation "SVG source string for the backend icon.
Should use \"currentColor\" for fill/stroke to inherit face colors,
or hardcode a brand color (e.g. \"#D97757\").")
  (icon-fallback nil :type (or string null)
                 :documentation "Short text fallback when SVG is unavailable, e.g. \"CC\"."))

;;;;;; Icons

(defun agent-log--svg-icon (svg-data &optional face)
  "Return a propertized string displaying SVG-DATA as an inline icon.
FACE determines the color (default `default').
\"currentColor\" in the SVG is replaced with the foreground of FACE.
Returns an empty string when SVG support is unavailable."
  (if (not (image-type-available-p 'svg))
      ""
    (let* ((face (or face 'default))
           (fg (face-foreground face nil t))
           (h (frame-char-height))
           (colored (replace-regexp-in-string
                     "currentColor" (or fg "#000") svg-data t t))
           (img (create-image colored 'svg t :height h :ascent 'center)))
      (propertize " " 'display img 'rear-nonsticky '(display)))))

(defun agent-log--backend-icon (backend)
  "Return an icon string for BACKEND.
Uses the SVG icon when available, otherwise the text fallback."
  (if-let* ((svg (agent-log-backend-icon-svg backend))
            (rendered (agent-log--svg-icon svg))
            ((not (string-empty-p rendered))))
      rendered
    (or (agent-log-backend-icon-fallback backend) "")))

;;;;;; Generic functions

(cl-defgeneric agent-log--read-sessions (backend)
  "Return an alist of (SESSION-ID . METADATA) for BACKEND.
METADATA is a plist with at least :display, :timestamp, :project,
:file, and :file-dir.  Sessions are sorted most-recent-first.")

(cl-defgeneric agent-log--build-session-file-index (backend)
  "Return a hash table mapping session IDs to file paths for BACKEND.")

(cl-defgeneric agent-log--find-session-file (backend session-id)
  "Return the JSONL file path for SESSION-ID under BACKEND, or nil.")

(cl-defgeneric agent-log--parts (backend record)
  "Return what log RECORD of BACKEND holds, as a list of parts.
`agent-transcript-parts' says what a part is.  Without a BACKEND, which is
so when no agent is installed, RECORD is taken for one of Claude Code."
  (:method ((_backend null) record)
   (agent-transcript-parts 'claude-code record))
  (:method ((backend agent-log-backend) record)
   (agent-transcript-parts (agent-log-backend-key backend) record)))

(cl-defgeneric agent-log--join-turns (backend turns)
  "Return TURNS, one for each record of a log of BACKEND, as it shows them.
A backend that writes one turn in many records puts them together here."
  (:method (_backend turns) turns))

(cl-defgeneric agent-log--metadata-records (backend records)
  "Return what RECORDS of a log of BACKEND say about the session as a whole.
Each is a plist with `:type', \"progress\" when it says where the session
ran, in `:cwd', and \"user\" or \"assistant\" when it is a message; and
with `:timestamp'.  What counts as a message here can differ from what
`agent-log--turns' shows.  The names of rendered files depend on it, and
agent-log moves a file whose name changes, so do not bring the two in
line."
  (:method ((_backend null) records) records))

(cl-defgeneric agent-log--extract-session-metadata (backend entries)
  "Extract session metadata from ENTRIES for BACKEND.
Returns a plist with :project and :date.")

(cl-defgeneric agent-log--first-user-text (backend entries)
  "Return the text of the first user message in ENTRIES for BACKEND.
ENTRIES are as `agent-log--metadata-records' returns them.")

(cl-defgeneric agent-log--metadata-fallback-from-file (backend file)
  "Return fallback render metadata for FILE under BACKEND."
  (:method ((_backend null) _file) nil)
  (:method ((_backend agent-log-backend) _file) nil))

(cl-defgeneric agent-log--backend-browser-notice (backend)
  "Return a short notice about BACKEND for the session browser, or nil.
Use it to report a problem that leaves BACKEND's session list incomplete."
  (:method ((_backend agent-log-backend)) nil))

(cl-defgeneric agent-log--summarize-tool-input-by-name (backend name input)
  "Return a one-line summary for tool NAME with INPUT plist for BACKEND.")

(cl-defgeneric agent-log--summary-line-candidate-p (backend line)
  "Return non-nil if LINE, the start of a log line, may hold something said.
BACKEND tells by the type of the record only, since what was said can
quote anything."
  (:method ((_backend agent-log-backend) _line) t))

(cl-defgeneric agent-log--active-session-ids (backend &optional sessions)
  "Return live session IDs for BACKEND.
When SESSIONS is non-nil, reuse that session catalog for any lookup
needed to identify live sessions.")

(cl-defgeneric agent-log--resume-session (backend session-id)
  "Resume the session SESSION-ID in the coding agent for BACKEND.")

(cl-defgeneric agent-log--current-buffer-p (backend)
  "Return non-nil if the current buffer is a live session buffer for BACKEND."
  (:method ((_backend agent-log-backend)) nil))

(cl-defgeneric agent-log--current-buffer-session-file (backend)
  "Return the JSONL session file for the current buffer under BACKEND.
Return nil if no matching session file can be identified."
  (:method ((_backend agent-log-backend)) nil))

(cl-defgeneric agent-log--backend-source-directories (backend)
  "Return source directories owned by BACKEND.
This identifies which backend a rendered artifact's recorded source
belongs to."
  (:method ((backend agent-log-backend))
    (list (agent-log-backend-directory backend))))

(cl-defgeneric agent-log--session-id-from-file (backend file)
  "Return the session ID for FILE under BACKEND.
The default strips the extension from the basename, which is correct
for backends whose filenames are themselves session IDs."
  (:method ((_backend agent-log-backend) file)
   (file-name-sans-extension (file-name-nondirectory file))))

;;;;; Customization

(defgroup agent-log nil
  "Browse AI coding agent session logs."
  :group 'tools
  :prefix "agent-log-")

(defcustom agent-log-backends
  '((claude-code . agent-log-claude)
    (codex . agent-log-codex))
  "Alist mapping backend key symbols to their feature (file) names.
Each backend file is loaded on first use."
  :type '(alist :key-type symbol :value-type symbol))

(defcustom agent-log-active-backends 'auto
  "Backends to scan for sessions.
A list of backend key symbols, or the symbol `auto' to detect
installed tools by checking for their config directories."
  :type '(choice (const :tag "Auto-detect installed" auto)
                 (repeat :tag "Explicit list" symbol)))

(defvar agent-log-live-session-info-function nil
  "Function reporting whether a historical session is currently live.
When non-nil, called with BACKEND-KEY (a backend key symbol such as
`claude-code' or `codex') and SESSION-ID (a string).  Returns a plist
\(:buffer BUFFER :state STATE) when that session is running in a live
buffer, where STATE is a symbol such as `busy', `waiting',
`background-waiting', or `unknown'; nil otherwise.  Installed by the
optional agent integration in `agent-log-agent.el'; nil means no live
information is available.")

(defvar agent-log-live-session-info-table-function nil
  "Function returning a snapshot of every currently live session.
When non-nil, called without arguments and returns an equal-tested hash
table keyed by (BACKEND-KEY . SESSION-ID).  Values use the same
\(:buffer BUFFER :state STATE) plist as
`agent-log-live-session-info-function'.  An installed function is
authoritative even when it returns an empty table.")

(defface agent-log-live-state
  '((t :inherit success :weight bold))
  "Face for the live-state tag on sessions in the browser."
  :group 'agent-log)

;;;;;; Backend registry

(defvar agent-log--backend-registry (make-hash-table :test #'eq)
  "Hash table mapping backend key symbols to backend struct instances.")

(defun agent-log--register-backend (key instance)
  "Register backend INSTANCE under KEY."
  (puthash key instance agent-log--backend-registry))

(defun agent-log--get-backend (key)
  "Return the backend instance for KEY, loading it if needed.
Returns nil if KEY is not in `agent-log-backends'."
  (or (gethash key agent-log--backend-registry)
      (when-let* ((feature (alist-get key agent-log-backends)))
        (require feature nil t)
        (gethash key agent-log--backend-registry))))

(defun agent-log--detect-backends ()
  "Return a list of backend keys whose directories exist."
  (let (result)
    (pcase-dolist (`(,key . ,_feature) agent-log-backends)
      (when-let* ((instance (agent-log--get-backend key))
                  (dir (agent-log-backend-directory instance)))
        (when (file-directory-p (expand-file-name dir))
          (push key result))))
    (nreverse result)))

(defun agent-log--active-backend-instances ()
  "Return a list of backend instances for all active backends."
  (let ((keys (if (eq agent-log-active-backends 'auto)
                  (agent-log--detect-backends)
                agent-log-active-backends)))
    (delq nil (mapcar #'agent-log--get-backend keys))))

(defcustom agent-log-ignored-project-regexps
  '("\\`/tmp\\(/\\|\\'\\)" "\\`/private/tmp\\(/\\|\\'\\)")
  "Regexps matching project paths to exclude from session listings.
A session whose working directory matches any of these regexps is
omitted from `agent-log-browse-sessions', `agent-log-open-latest',
and AI search.  The default excludes throwaway sessions run under the
system temporary directory (for example, scratch directories used when
testing a coding agent).  Such sessions remain on disk and can still be
opened explicitly with `agent-log-open-file' or `agent-log-open-session'."
  :type '(repeat regexp))

(defcustom agent-log-session-sort-key 'creation-time
  "Which timestamp to display and sort by in the session browser.
The value `creation-time' sorts by the session timestamp recorded
by the backend.  The value `modification-time' sorts by the backend's
recorded last activity time, using the source JSONL file's modification
time only for backends that do not supply an activity timestamp."
  :type '(choice (const :tag "Creation time" creation-time)
                 (const :tag "Modification time" modification-time)))

(defun agent-log--read-all-sessions (&optional strict)
  "Return merged sessions from all active backends, sorted most-recent-first.
Each backend reports the sessions its own native resume command offers,
apart from any exception it documents, so Agent Log applies no membership
filter of its own beyond `agent-log-ignored-project-regexps'.  When
STRICT is non-nil, signal if any backend catalog cannot be read instead
of returning an incomplete catalog."
  (let ((all '()))
    (dolist (backend (agent-log--active-backend-instances))
      (condition-case err
          (setq all (nconc all (agent-log--read-sessions backend)))
        (error
         (if strict
             (signal (car err) (cdr err))
           (message "agent-log: failed to read sessions from %s: %s"
                    (agent-log-backend-name backend)
                    (error-message-string err))))))
    (setq all (seq-remove #'agent-log--session-ignored-p all))
    (agent-log--sort-sessions all)))

(defun agent-log--sort-sessions (sessions)
  "Return SESSIONS sorted according to `agent-log-session-sort-key'."
  (sort (copy-sequence sessions)
        (lambda (a b)
          (agent-log--timestamp>
           (agent-log--session-sort-value a)
           (agent-log--session-sort-value b)))))

(defun agent-log--session-sort-value (session)
  "Return the sortable timestamp for SESSION."
  (let ((metadata (cdr session)))
    (pcase agent-log-session-sort-key
      ('modification-time
       (or (plist-get metadata :updated-timestamp)
           (agent-log--session-file-mtime-ms metadata)
           (plist-get metadata :timestamp)))
      (_ (plist-get metadata :timestamp)))))

(defun agent-log--session-file-mtime-ms (metadata)
  "Return METADATA's source file modification time in milliseconds."
  (cdr (agent-log--session-file-state metadata)))

(defun agent-log--session-file-state (metadata)
  "Return cached source file state for METADATA.
The return value is a cons cell (SIZE . MTIME-MS), where SIZE is
the source file size in bytes and MTIME-MS is the source file
modification time in milliseconds."
  (let ((cached (plist-get metadata :source-file-state)))
    (cond
     ((consp cached) cached)
     ((eq cached 'missing) nil)
     (t (or (agent-log--cache-session-file-state metadata)
            (progn (plist-put metadata :source-file-state 'missing)
                   nil))))))

(defun agent-log--cache-session-file-state (metadata)
  "Read and cache source file state for METADATA."
  (when-let* ((file (plist-get metadata :file))
              (attrs (file-attributes file)))
    (let ((state (cons (file-attribute-size attrs)
                       (* 1000 (float-time
                                (file-attribute-modification-time attrs))))))
      (plist-put metadata :source-file-state state)
      state)))

(defun agent-log--session-ignored-p (session)
  "Return non-nil when SESSION's project matches an ignored regexp.
The project path is tested against `agent-log-ignored-project-regexps'."
  (let ((project (or (plist-get (cdr session) :project) "")))
    (seq-some (lambda (regexp) (string-match-p regexp project))
              agent-log-ignored-project-regexps)))

(defun agent-log--find-session-file-any (session-id)
  "Try all active backends to find SESSION-ID, return file path or nil."
  (cl-loop for backend in (agent-log--active-backend-instances)
           thereis (agent-log--find-session-file backend session-id)))

;;;;;; Forward declarations for agent-log-claude.el

(declare-function agent-log-rename-sessions "agent-log-claude")
(declare-function agent-log-claude--session-end-handler "agent-log-claude")
(declare-function agent-log-claude--maybe-rename-session "agent-log-claude")
(defvar claude-code-event-hook)

;;;;;; Forward declarations for agent-log-codex.el

(declare-function agent-log-codex--session-end-handler "agent-log-codex")
(declare-function agent-log-codex--install-hooks "agent-log-codex")
(defvar codex-event-hook)

(defcustom agent-log-directory "~/.claude"
  "Root directory of Claude Code configuration.
This variable is used by the Claude Code backend.  In future
versions it will move to `agent-log-claude-directory'."
  :type 'directory)

(defcustom agent-log-rendered-directory "~/.claude/rendered"
  "Directory where rendered Markdown files are stored.
This variable is used by the Claude Code backend.  In future
versions it will move to a backend-specific customization."
  :type 'directory)

(defcustom agent-log-show-thinking 'collapsed
  "How to display assistant thinking blocks.
`hidden' omits them entirely, `collapsed' shows them folded under
a heading, `visible' shows them expanded."
  :type '(choice (const :tag "Hidden" hidden)
                 (const :tag "Collapsed" collapsed)
                 (const :tag "Visible" visible)))

(defcustom agent-log-show-tools 'collapsed
  "How to display tool-use and tool-result sections.
`hidden' omits them entirely, `collapsed' shows them folded under
a heading, `visible' shows them expanded."
  :type '(choice (const :tag "Hidden" hidden)
                 (const :tag "Collapsed" collapsed)
                 (const :tag "Visible" visible)))

(defcustom agent-log-timestamp-format "%Y-%m-%d %H:%M:%S"
  "Format string for timestamps in rendered output."
  :type 'string)

(defcustom agent-log-max-tool-input-length 200
  "Maximum characters to show for tool input summaries."
  :type 'integer)

(defcustom agent-log-max-tool-result-length 500
  "Maximum characters to show for tool result content."
  :type 'integer)

(defcustom agent-log-live-update t
  "Whether to watch the JSONL file for live updates."
  :type 'boolean)

(defcustom agent-log-group-by-project nil
  "Whether to group sessions by project in the browser.
When non-nil, `agent-log-browse-sessions' first prompts for a
project, then for a session within that project."
  :type 'boolean)

(defcustom agent-log-project-column-max-width 24
  "Project-column width the session browser keeps even when space is short.
The project column grows to fit the longest project name on display
whenever the frame has room for that without truncating any session
summary.  Sessions still showing their first prompt, because no
summary exists yet, do not limit the column.  When it does not, the
column is narrowed to the room left, but never below this many columns,
and longer names are abbreviated with an ellipsis.  Set to nil to always
size the column to the longest project name on display."
  :type '(choice (const :tag "No maximum" nil)
                 (integer :tag "Columns")))

(defcustom agent-log-slug-max-length 50
  "Maximum length of the slug portion of rendered filenames."
  :type 'integer)

(defcustom agent-log-summary-backend nil
  "The gptel backend name for summary generation, e.g. \"Gemini\" or \"Claude\".
When nil, the backend is inferred from `agent-log-summary-model', falling
back to `gptel-backend'."
  :type '(choice (const :tag "Infer from model or use gptel default" nil)
                 (string :tag "Backend name")))

(defcustom agent-log-summary-model nil
  "The gptel model for summary generation, e.g. `claude-haiku-4-5-20251001'.
When nil, defaults to `gptel-model'."
  :type '(choice (const :tag "Use gptel default" nil)
                 (symbol :tag "Model name")))

(defcustom agent-log-summary-max-content-length 8000
  "Maximum characters of conversation text sent to the LLM for summarization."
  :type 'integer)

(defcustom agent-log-summary-method 'gptel
  "How agent-log generates session summaries.
The value is one of these symbols:

`gptel'      Send the request through gptel, as configured by
             `agent-log-summary-backend' and `agent-log-summary-model'.
`agent-cli'  Run an agent command-line tool you are already logged in
             to, so no API key is needed: Claude Code (`claude -p' with
             the Haiku model) when it is installed and logged in,
             otherwise Codex (`codex exec' with low reasoning effort).
             When neither is usable, no summary is generated and the
             reason is reported once.
`claude'     Run Claude Code only.
`codex'      Run Codex only.

The command-line runs save no transcript of their own, so they never
appear as sessions to browse or summarize."
  :type '(choice (const :tag "gptel" gptel)
                 (const :tag "Claude Code, else Codex" agent-cli)
                 (const :tag "Claude Code" claude)
                 (const :tag "Codex" codex)))

(defcustom agent-log-summary-claude-program "claude"
  "The Claude Code executable used when summaries run through Claude Code."
  :type 'string)

(defcustom agent-log-summary-codex-program "codex"
  "The Codex executable used when summaries run through Codex."
  :type 'string)

(defcustom agent-log-summary-codex-model nil
  "The Codex model for summaries, as a model name string.
When nil, Codex uses its built-in default model.  This applies only when
`agent-log-summary-method' runs Codex."
  :type '(choice (const :tag "Codex default" nil)
                 (string :tag "Model name")))

(defcustom agent-log-summary-cli-timeout 120
  "Seconds a command-line summary run may take before it is stopped.
A run that is stopped counts as a failed summary."
  :type 'number)

(declare-function agent-log-redact--update-session-end-hook "agent-log-redact")

(defun agent-log--update-redact-session-end-hook ()
  "Apply `agent-log-auto-redact-sessions', loading `agent-log-redact' if on.
That library installs the scrub hook as it loads.  Wait for `agent-log'
to finish loading first, since this runs from the option's setter."
  (cond ((featurep 'agent-log-redact)
         (agent-log-redact--update-session-end-hook))
        ((bound-and-true-p agent-log-auto-redact-sessions)
         (with-eval-after-load 'agent-log
           (require 'agent-log-redact)))))

(defcustom agent-log-auto-redact-sessions nil
  "When non-nil, run `agent-log-redact-scrub-jsonl' after a session ends.
Hooks into Claude Code's event mechanism via `claude-code-event-hook'.
Scrubbing is deferred by `agent-log-redact-active-session-seconds'
plus a small buffer so the just-ended session's JSONL ages past the
active-session window and gets scrubbed on the same run.  Requires
the `claude-code' package.  Codex has no equivalent event hook, so
Codex sessions are only scrubbed by manual invocation.

Turning this on loads `agent-log-redact' once `agent-log' has loaded, so
renders are redacted and the scrub runs from startup."
  :type 'boolean
  :set (lambda (sym val)
         (set-default sym val)
         (agent-log--update-redact-session-end-hook)))

(defun agent-log--session-end-hook-needed-p ()
  "Return non-nil if either auto-sync or auto-summarize is enabled."
  (or (bound-and-true-p agent-log-auto-sync-sessions)
      (bound-and-true-p agent-log-auto-summarize-sessions)))

(defun agent-log--update-session-end-hook (&rest _)
  "Install or remove the session-end hook based on current settings."
  (agent-log--update-claude-session-end-hook)
  (agent-log--update-codex-session-end-hook))

(autoload 'agent-log-claude--session-end-handler "agent-log-claude")
(autoload 'agent-log-codex--install-hooks "agent-log-codex")

(defun agent-log--update-claude-session-end-hook ()
  "Install or remove the Claude Code session-end hook.
The handler is autoloaded, so installing it loads nothing and works from
startup; `agent-log-claude' loads on the first event.  Waiting for that
library to load instead left the automatic actions off until something
else happened to load it."
  (if (agent-log--session-end-hook-needed-p)
      (add-hook 'claude-code-event-hook
                #'agent-log-claude--session-end-handler)
    (remove-hook 'claude-code-event-hook
                 #'agent-log-claude--session-end-handler)))

(defun agent-log--update-codex-session-end-hook ()
  "Install or remove the Codex session-end hook.
Install it once `agent-log' has loaded, loading `agent-log-codex' if
needed, so the automatic actions work from startup.  An option's setter
can run while `agent-log' is still loading, and `agent-log-codex'
requires it."
  (when (or (featurep 'agent-log-codex)
            (agent-log--session-end-hook-needed-p))
    (with-eval-after-load 'agent-log
      (agent-log-codex--install-hooks
       (agent-log--session-end-hook-needed-p)))))

(defvar agent-log--auto-summary-sweep-timer nil
  "Timer used to periodically sweep for unsummarized sessions.")

(defvar agent-log-auto-summarize-sessions)
(defvar agent-log-auto-summarize-sweep-interval)

(defun agent-log--update-auto-summary-sweep-timer (&rest _)
  "Install or cancel the automatic summary backlog sweep timer."
  (when (timerp agent-log--auto-summary-sweep-timer)
    (cancel-timer agent-log--auto-summary-sweep-timer))
  (setq agent-log--auto-summary-sweep-timer nil)
  (when (agent-log--auto-summary-sweep-enabled-p)
    (agent-log--schedule-auto-summary-sweep)))

(defun agent-log--schedule-auto-summary-sweep ()
  "Schedule the next automatic summary backlog sweep."
  (when (agent-log--auto-summary-sweep-enabled-p)
    (setq agent-log--auto-summary-sweep-timer
          (run-at-time agent-log-auto-summarize-sweep-interval
                       nil
                       #'agent-log--auto-summary-sweep-timer-fired))))

(defun agent-log--auto-summary-sweep-timer-fired ()
  "Run an automatic summary sweep and schedule the next one."
  (setq agent-log--auto-summary-sweep-timer nil)
  (unwind-protect
      (agent-log--auto-summary-sweep)
    (agent-log--schedule-auto-summary-sweep)))

(defun agent-log--auto-summary-sweep-enabled-p ()
  "Return non-nil when automatic backlog sweeps should be scheduled."
  (and (bound-and-true-p agent-log-auto-summarize-sessions)
       (boundp 'agent-log-auto-summarize-sweep-interval)
       (numberp agent-log-auto-summarize-sweep-interval)
       (> agent-log-auto-summarize-sweep-interval 0)))

(defun agent-log--auto-summary-sweep-timer-current-p ()
  "Return non-nil if the automatic summary sweep timer can still fire."
  (and (timerp agent-log--auto-summary-sweep-timer)
       (memq agent-log--auto-summary-sweep-timer timer-list)
       (not (timer--triggered agent-log--auto-summary-sweep-timer))))

(defun agent-log--ensure-auto-summary-sweep-timer ()
  "Repair the automatic summary sweep timer when it is missing or stale."
  (when (and (agent-log--auto-summary-sweep-enabled-p)
             (not (agent-log--auto-summary-sweep-timer-current-p)))
    (agent-log--update-auto-summary-sweep-timer)))

(defcustom agent-log-auto-sync-sessions nil
  "Whether to sync sessions when an agent session stops.
When non-nil, the stopped session is rendered automatically when
Claude Code or Codex reports a Stop event.  If the event cannot be
resolved to a session, automatic sync is skipped."
  :type 'boolean
  :set (lambda (sym val)
         (set-default sym val)
         (agent-log--update-session-end-hook)))

(defcustom agent-log-sync-yield-delay 0.01
  "Seconds archive sync yields between rendered sessions.
A small positive delay keeps the Emacs command loop responsive during
large migrations."
  :type 'number)

(defcustom agent-log-auto-summarize-sessions nil
  "Whether to summarize sessions when an agent session stops.
When non-nil, the stopped session is summarized automatically when
Claude Code or Codex reports a Stop event.  A periodic background
batch sweep also picks up sessions that were created outside the
Emacs event hooks."
  :type 'boolean
  :set (lambda (sym val)
         (set-default sym val)
         (agent-log--update-session-end-hook)
         (agent-log--update-auto-summary-sweep-timer)))

(defcustom agent-log-auto-summarize-sweep-interval 900
  "Seconds between automatic background sweeps for unsummarized sessions.
When `agent-log-auto-summarize-sessions' is non-nil, the sweep
starts a separate batch Emacs process that scans the archive and
summarizes a bounded number of pending sessions.  Set this option
to nil to disable backlog sweeps while keeping session-end
summaries enabled."
  :type '(choice (const :tag "Disable periodic backlog sweeps" nil)
                 (integer :tag "Seconds"))
  :set (lambda (sym val)
         (set-default sym val)
         (agent-log--update-auto-summary-sweep-timer)))

(defcustom agent-log-auto-summarize-sweep-limit 20
  "Maximum number of pending sessions summarized by each backlog sweep."
  :type 'integer)

(agent-log--update-auto-summary-sweep-timer)

(defcustom agent-log-auto-rename-sessions nil
  "When non-nil, rename sessions automatically after summarization.
Each time a session receives an AI summary, its one-line summary
is slugified and written as a custom-title entry in the session
JSONL file, making it visible in Claude Code's /resume picker."
  :type 'boolean)

;;;;; AI search

(defcustom agent-log-search-scope-backend nil
  "The gptel backend name for search scope narrowing (stage 1).
When nil, the backend is inferred from `agent-log-search-scope-model',
falling back to `gptel-backend'."
  :type '(choice (const :tag "Infer from model or use gptel default" nil)
                 (string :tag "Backend name")))

(defcustom agent-log-search-scope-model nil
  "The gptel model for search scope narrowing (stage 1).
When nil, defaults to `gptel-model'.  A small, fast model (e.g.
`claude-haiku-4-5-20251001') is recommended."
  :type '(choice (const :tag "Use gptel default" nil)
                 (symbol :tag "Model name")))

(defcustom agent-log-search-backend nil
  "The gptel backend name for search selection (stage 2).
When nil, the backend is inferred from `agent-log-search-model',
falling back to `gptel-backend'."
  :type '(choice (const :tag "Infer from model or use gptel default" nil)
                 (string :tag "Backend name")))

(defcustom agent-log-search-model nil
  "The gptel model for search selection (stage 2).
When nil, defaults to `gptel-model'."
  :type '(choice (const :tag "Use gptel default" nil)
                 (symbol :tag "Model name")))

(defcustom agent-log-search-budget '(tokens . 50000)
  "Per-request budget threshold for AI search, as a (TYPE . LIMIT) cons cell.
TYPE is `tokens' or `dollars'.

Before stage 2, the estimated cost of the prompt is compared to
this threshold.  If it exceeds the limit, the user is asked to
confirm via `y-or-n-p'.

In `tokens' mode, usage is estimated heuristically at one token
per four characters.  In `dollars' mode, cost estimation requires
the `gptel-plus' package; if unavailable, the budget is not enforced."
  :type '(choice (cons :tag "Token limit" (const :tag "" tokens) integer)
                 (cons :tag "Dollar limit" (const :tag "" dollars) number)))

;;;;; Internal variables

(defvar-local agent-log--backend nil
  "Backend instance for the current buffer.
Set when a session is opened so that buffer-local operations
\(live updates, rendering, resume) dispatch to the correct backend.")

(defvar-local agent-log--source-file nil
  "Path to the JSONL file being displayed.")

(defvar-local agent-log--file-offset nil
  "Offset in the log just past the last record this buffer shows, in bytes.")

(defvar-local agent-log--turn-offset nil
  "Offset in the log where the last turn this buffer shows starts, in bytes.
Nil when it is not known: then the whole log must be rendered again
before more can be added.")

(defvar-local agent-log--render-state nil
  "State of the last whole render that a live update asked for, or nil.
It is a list that stands for the render while that is under way, `done'
once this buffer shows it, until an update has built on it, and `failed'
when live updates have stopped.")

(defvar-local agent-log--watcher nil
  "The current watch on the log, as a list of its file-notify descriptor.
Compare the list with `eq', not the descriptor: a new watch can get the
number of an old one whose last event is still to come.")

(defvar-local agent-log--session-project nil
  "Project name for the current session.")

(defvar-local agent-log--session-date nil
  "Date string for the current session.")

(defvar-local agent-log--session-id nil
  "Session ID (UUID) for the current buffer.")

(defvar-local agent-log--rendered-file nil
  "Path to the rendered .md file for the current session.")

(defvar agent-log--summarize-active nil
  "Non-nil when summary generation is in progress.")

(defvar agent-log--summary-workers (make-hash-table :test #'equal)
  "Background automatic summary workers keyed by session ID.
Each value is a cons cell (PROCESS . STATE-FILE).")

(defvar agent-log--summarize-stop nil
  "When non-nil, stop summary generation after the current request.")

(defvar agent-log--summarize-generation 0
  "Generation counter for summary runs.
Incremented each time `agent-log-summarize-sessions' starts a new run.
Callbacks and timers from a previous generation are ignored, preventing
stale callbacks from forking duplicate chains.")

(defvar agent-log--summarize-request-id nil
  "Nonce for the current in-flight gptel request.
Set before each `gptel-request' and consumed by the first callback
invocation.  Subsequent callbacks for the same request see a mismatch
and are silently ignored, preventing chain forking from streaming.")

(defvar agent-log--summarize-archive-total nil
  "Total number of discovered sessions in the current summary run.")

(defvar agent-log--summarize-blocked-reason nil
  "Human-readable reason why summary auto-runs are suspended.
Set when a run aborts due to an unrecoverable API error such as an
expired or invalid key.  While non-nil, the auto-summarize hook skips
without re-triggering.  Cleared by an interactive call to
`agent-log-summarize-sessions'.")

(defvar agent-log--summarize-consecutive-failures 0
  "Count of consecutive failed summary requests in the current run.
Reset to 0 on success and at the start of each new run.")

(defvar agent-log--summarize-failures 0
  "Count of sessions whose summary failed in the current batch worker.
Background workers exit non-zero when it is positive, so that the
parent Emacs reports the failure instead of exiting silently.")

(defvar agent-log--rendered-summary-active nil
  "Non-nil when rendered-only summary recovery is in progress.")

(defvar agent-log--rendered-summary-stop nil
  "When non-nil, stop rendered-only summary recovery after this request.")

(defvar agent-log--rendered-summary-generation 0
  "Generation counter for rendered-only summary recovery runs.")

(defvar agent-log--rendered-summary-request-id nil
  "Nonce for the active rendered-only summary recovery request.")

(defconst agent-log--no-conversation-sentinel "(no conversation)"
  "Sentinel stored as :summary-oneline for sessions with no user/assistant text.
Used to distinguish \"already processed, nothing to summarize\" from
\"not yet summarized\" (nil).")

(defconst agent-log--summarize-max-consecutive-failures 3
  "Abort the current summary run after this many consecutive failures.")

;; Concurrency control for async summary generation
;; -------------------------------------------------
;; `agent-log--summarize-generation' and `agent-log--summarize-request-id'
;; work together to prevent duplicate chains.  gptel may invoke a callback
;; multiple times (e.g. partial streaming chunks), and any callback that
;; schedules the next request can fork the chain.  The generation counter
;; invalidates an entire run when the user stops or restarts, while the
;; request-id nonce ensures only the *first* callback per request advances
;; the chain.  Both must match for a callback to take effect.

(defvar agent-log--search-sessions-cache nil
  "Cached sessions alist for the current search.
Used when following links in the result buffer.")

(defvar agent-log--search-index-cache nil
  "Cached index hash table for the current search.
Used when following links in the result buffer.")

(defun agent-log--default-backend ()
  "Return the buffer-local backend, or the first active backend."
  (or agent-log--backend (car (agent-log--active-backend-instances))))

(defun agent-log--backend-for-file (file)
  "Return the backend whose directory contains FILE, or the default backend."
  (let ((file (expand-file-name file)))
    (or (cl-loop for backend in (agent-log--active-backend-instances)
                 when (seq-some
                       (lambda (directory)
                         (agent-log--path-under-directory-p file directory))
                       (agent-log--backend-source-directories backend))
                 return backend)
        (agent-log--default-backend))))

;;;;; Entry points

;;;###autoload
(defun agent-log-browse-sessions ()
  "Browse sessions and open the selected one.
When `agent-log-group-by-project' is non-nil, first prompts for
a project, then for a session within that project."
  (interactive)
  (let ((sessions (agent-log--read-all-sessions)))
    (if agent-log-group-by-project
        (agent-log--browse-grouped sessions)
      (agent-log--browse-flat sessions))))

;;;###autoload
(defun agent-log-open-file (file)
  "Open and render the JSONL session log at FILE."
  (interactive "fJSONL file: ")
  (let* ((file (expand-file-name file))
         (backend (agent-log--backend-for-file file))
         (session-id (agent-log--session-id-from-file backend file))
         (entries (agent-log--read-metadata-records file backend))
         (progress (agent-log--find-progress-entry entries))
         (ts-iso (agent-log--find-session-timestamp entries))
         (epoch-ms (when (stringp ts-iso)
                     (agent-log--iso-to-epoch-ms ts-iso)))
         (display (or (and backend
                           (agent-log--first-user-text backend entries))
                      ""))
         (project (when progress (or (plist-get progress :cwd) "")))
         (metadata (list :file file
                         :timestamp epoch-ms
                         :project (or project "")
                         :display display
                         :backend backend)))
    (agent-log--open-rendered session-id metadata)))

(defconst agent-log--metadata-head-bytes (* 1024 1024)
  "Bytes read from the start of a session file to find its metadata.")

(defun agent-log--metadata-from-file (file backend)
  "Return render metadata parsed from FILE for BACKEND.
Only the single session file is parsed; this does not scan the
archive."
  (agent-log--merge-render-metadata
   (agent-log--metadata-from-entries
    file backend (agent-log--metadata-entries file backend))
   (agent-log--metadata-fallback-from-file backend file)))

(defun agent-log--metadata-entries (file backend)
  "Return the parsed entries of FILE that its BACKEND metadata needs.
Session files grow to hundreds of megabytes, and parsing one whole on
the main thread allocates gigabytes and freezes Emacs in garbage
collection.  The metadata comes from the first progress entry, first
message and first user text, which lie near the top of the file, so
parse only its first `agent-log--metadata-head-bytes'.  When that head
has no first user text, parse the whole file."
  (let ((size (file-attribute-size (file-attributes file))))
    (or (when (and size (> size agent-log--metadata-head-bytes))
          (let* ((backend (or backend (agent-log--default-backend)))
                 (head (plist-get (agent-transcript-read
                                   file #'list
                                   :before agent-log--metadata-head-bytes)
                                  :items))
                 (entries (if backend
                              (agent-log--metadata-records backend head)
                            head)))
            (when (and backend (agent-log--first-user-text backend entries))
              entries)))
        (agent-log--read-metadata-records file backend))))

(defun agent-log--metadata-from-entries (file backend entries)
  "Return render metadata for FILE and BACKEND from parsed ENTRIES."
  (let* ((progress (agent-log--find-progress-entry entries))
         (ts-iso (agent-log--find-session-timestamp entries))
         (epoch-ms (when (stringp ts-iso)
                     (agent-log--iso-to-epoch-ms ts-iso)))
         (display (or (and backend
                           (agent-log--first-user-text backend entries))
                      ""))
         (project (when progress (or (plist-get progress :cwd) ""))))
    (list :file file
          :timestamp epoch-ms
          :project (or project "")
          :display display
          :backend backend)))

(defun agent-log--merge-render-metadata (metadata parsed)
  "Return METADATA filled with missing values from PARSED."
  (let ((merged (copy-sequence metadata)))
    (dolist (key '(:timestamp :project :display :backend :file :file-dir))
      (let ((current (plist-get merged key))
            (fallback (plist-get parsed key)))
        (when (and (or (null current)
                       (and (stringp current) (string-empty-p current)))
                   fallback
                   (not (and (stringp fallback) (string-empty-p fallback))))
          (setq merged (plist-put merged key fallback)))))
    merged))

;;;###autoload
(defun agent-log-open-latest ()
  "Open the most recent session."
  (interactive)
  (let ((sessions (agent-log--read-all-sessions)))
    (unless sessions
      (user-error "No sessions found"))
    (let* ((latest (car sessions))
           (session-id (car latest))
           (metadata (cdr latest)))
      (agent-log--open-rendered session-id metadata))))

(defun agent-log--backend-for-current-buffer ()
  "Return the backend whose live-session buffer matches the current buffer."
  (cl-some (lambda (backend)
             (and (agent-log--current-buffer-p backend) backend))
           (agent-log--active-backend-instances)))

;;;###autoload
(defun agent-log-open-current-session ()
  "Open the log for the AI coding agent session in the current buffer.
The current buffer must be a live session buffer for one of the
active backends (e.g. Claude Code or Codex)."
  (interactive)
  (let ((backend (agent-log--backend-for-current-buffer)))
    (unless backend
      (user-error "Not in a recognized AI coding agent buffer"))
    (if-let* ((file (agent-log--current-buffer-session-file backend)))
        (agent-log-open-file file)
      (user-error "No session log found for %s"
                  (agent-log-backend-name backend)))))

;;;###autoload
(defun agent-log-open-directory ()
  "Open the rendered Markdown directory in Dired."
  (interactive)
  (let ((dir (expand-file-name agent-log-rendered-directory)))
    (unless (file-directory-p dir)
      (make-directory dir t))
    (dired dir)))

;;;###autoload
(defun agent-log-open-session (session-id)
  "Open the session with SESSION-ID."
  (interactive "sSession ID: ")
  (let ((file (agent-log--find-session-file-any session-id)))
    (unless file
      (user-error "No JSONL file found for session %s" session-id))
    (agent-log-open-file file)))

;;;###autoload
(defun agent-log-sync-sessions (&optional callback)
  "Render all unrendered or stale sessions.
Renders each session in a subprocess.  When CALLBACK is non-nil,
call it exactly once with a terminal result plist.  Successful results
have `:ok' non-nil.  Failed results have `:ok' nil, a `:stage', and
either `:failures' or `:error'."
  (interactive)
  (let* ((sessions (agent-log--read-all-sessions t))
         (index (agent-log--read-index-strict))
         (_validated (agent-log--validate-render-sync-plan sessions))
         (pending (agent-log--pending-sessions sessions index))
         (baseline (make-hash-table :test #'equal))
         successful failures
         (finish
          (lambda ()
            (let* ((index-error
                    (condition-case err
                        (progn
                          (agent-log--commit-sync-index index successful baseline)
                          nil)
                      (error err)))
                   (result
                    (cond
                     (index-error
                      (list :ok nil :stage 'index :error index-error))
                     (failures
                      (list :ok nil :stage 'render
                            :failures (nreverse failures)))
                     (t (list :ok t)))))
              (if (plist-get result :ok)
                  (message "Session sync complete")
                (message
                 "Session sync failed during %s: %s"
                 (plist-get result :stage)
                 (if-let* ((err (plist-get result :error)))
                     (error-message-string err)
                   (format "%d render failure(s)"
                           (length (plist-get result :failures))))))
              (when callback
                (funcall callback result))))))
    (dolist (session pending)
      (puthash (car session) (copy-tree (gethash (car session) index)) baseline))
    (if (null pending)
        (progn
          (message "All %d sessions up to date" (length sessions))
          (funcall finish))
      (message "Syncing %d session(s)..." (length pending))
      (agent-log--sync-next
       pending 0 (length pending) finish
       (lambda (session err)
         (push (cons session err) failures))
       index t (lambda (session) (push session successful))))))

(defun agent-log--validate-render-sync-plan (sessions)
  "Validate SESSIONS before sync performs any filesystem mutation.
Every source must exist, backend/session IDs and desired paths must be
injective, and an occupied desired path must already have the expected
owner.  Signal on the first conflict; return non-nil otherwise."
  (let ((owners-by-id (make-hash-table :test #'equal))
        (owners-by-path (make-hash-table :test #'equal)))
    (dolist (session sessions)
      (let* ((session-id (car session))
             (metadata (cdr session))
             (backend (or (plist-get metadata :backend)
                          (agent-log--default-backend)))
             (owner (cons (agent-log-backend-key backend) session-id))
             (desired (agent-log--rendered-filepath session-id metadata))
             (existing-id-owner (gethash session-id owners-by-id))
             (existing-path-owner
              (gethash (expand-file-name desired) owners-by-path)))
        (when (and existing-id-owner
                   (not (equal existing-id-owner owner)))
          (error "Session ID %s belongs to multiple backends: %S and %S"
                 session-id (car existing-id-owner) (car owner)))
        (when (and existing-path-owner
                   (not (equal existing-path-owner owner)))
          (error "Rendered path collision at %s for %S and %S"
                 desired existing-path-owner owner))
        (when (and (file-exists-p desired)
                   (not (agent-log--rendered-owner-matches-p
                         desired session-id backend)))
          (error "Canonical rendered path belongs to another session: %s"
                 desired))
        (puthash session-id owner owners-by-id)
        (puthash (expand-file-name desired) owner owners-by-path)))
    t))

(defun agent-log--sync-session (session &optional callback)
  "Render SESSION asynchronously if it is unrendered or stale.
When CALLBACK is non-nil, call it with no arguments after the
session has been checked.  Return the render process.

This is automatic session-end work, so only a failure the user may need
to act on reaches the echo area.  A render given up because the log was
replaced meanwhile, or because a newer render of the session started, is
made good by the next one, so it goes only to the *Messages* buffer."
  (agent-log--render-session-async
   session nil nil
   (lambda (err)
     (cond ((null err))
           ((memq (car err) '(agent-log--source-changed
                              agent-log--render-superseded))
            (agent-log--log-quietly "agent-log: %s: %s; render deferred"
                                    (car session) (error-message-string err)))
           (t (message "Failed to render %s: %s"
                       (car session) (error-message-string err))))
     (when callback (funcall callback)))))

(defun agent-log--log-quietly (format-string &rest args)
  "Log FORMAT-STRING with ARGS to the *Messages* buffer only.
Use it for automatic background work that the user did not start and
need not act on, which would otherwise fill the echo area."
  (let ((inhibit-message t))
    (apply #'message format-string args)))

(defun agent-log--pending-sessions (sessions index)
  "Return sessions from SESSIONS that need rendering per INDEX."
  (seq-filter
   (lambda (session)
     (let* ((sid (car session))
            (meta (cdr session))
            (entry (gethash sid index))
            (rpath (when entry (plist-get entry :file)))
            (desired-path (agent-log--rendered-filepath sid meta))
            (backend (or (plist-get meta :backend)
                         (agent-log--default-backend)))
            (jfile (plist-get meta :file)))
       (and
        (stringp jfile)
        (file-readable-p jfile)
        (not (and (agent-log--rendered-current-p entry sid backend jfile)
                  (agent-log--same-path-p rpath desired-path))))))
   sessions))

(defun agent-log--rendered-current-p (entry session-id backend file)
  "Return non-nil when the rendered file of index ENTRY is up to date.
It must be that of SESSION-ID and BACKEND, and hold all of log FILE."
  (let ((rendered (plist-get entry :file)))
    (and rendered
         (file-exists-p rendered)
         (agent-log--rendered-matches-session-p
          rendered session-id backend file)
         (agent-log--rendered-whole-p entry file))))

(defun agent-log--rendered-whole-p (entry file)
  "Return non-nil when what index ENTRY describes holds all of log FILE.
A record that is only part written does not count, or a log whose last
line was cut off for good would be rendered again at every sync.  An
entry without `:jsonl-turn' is from a version that stored the size of
the log, so there only the size tells."
  (let ((end (plist-get entry :jsonl-size))
        (size (file-attribute-size (file-attributes file))))
    (and end size
         (or (= end size)
             (and (< end size)
                  (plist-member entry :jsonl-turn)
                  (not (agent-log--record-after-p file end)))))))

(defun agent-log--record-after-p (file offset)
  "Return non-nil when log FILE holds a whole line after byte OFFSET."
  (let (found)
    (agent-transcript-map-lines file (lambda (&rest _) (setq found t))
                                :start offset
                                :continue-p (lambda () (not found)))
    found))

(defun agent-log--sync-next
    (remaining done total &optional callback error-callback
               index defer-index-write success-callback)
  "Render the next session in REMAINING.
DONE sessions rendered so far out of TOTAL.  When CALLBACK is
non-nil, call it with no arguments after the last session.
When ERROR-CALLBACK is non-nil, call it with the failed session and
error data for each render failure.  INDEX and DEFER-INDEX-WRITE are
passed through to `agent-log--ensure-rendered'.  SUCCESS-CALLBACK,
when non-nil, receives each successfully rendered session."
  (if (null remaining)
      (progn
        (message "Sync complete: rendered %d session(s)" total)
        (when callback (funcall callback)))
    (let ((session (car remaining)))
      (agent-log--render-session-async
       session index defer-index-write
       (lambda (err)
         (when err
           (message "Failed to render %s: %s"
                    (car session) (error-message-string err))
           (when error-callback
             (funcall error-callback session err)))
         (when (and (not err) success-callback)
           (funcall success-callback session))
         (run-with-timer agent-log-sync-yield-delay nil #'agent-log--sync-next
                         (cdr remaining) (1+ done) total callback
                         error-callback index defer-index-write
                         success-callback))))))

(defvar agent-log--render-generations (make-hash-table :test #'equal)
  "Latest render token for each rendered directory and session ID.")

(define-error 'agent-log--index-changed "Session index changed during rendering")

(define-error 'agent-log--source-changed
              "Session log was replaced during rendering")

(define-error 'agent-log--render-superseded
              "Session render superseded by a newer one")

(define-error 'agent-log--summary-changed
              "Session summary changed during rendering")

(defun agent-log--render-session-async
    (session index defer-index-write callback)
  "Render SESSION in a subprocess, then publish it in this Emacs.
INDEX and DEFER-INDEX-WRITE control index publication as in
`agent-log--ensure-rendered'.  Call CALLBACK once with nil on success
or error data on failure.  The worker never changes the shared index
or canonical rendered files."
  (let* (directory state render-index index-state finished
         (retries 0)
         (rendered-directory agent-log-rendered-directory)
         (key (cons rendered-directory (car session)))
         (token (list t))
         (metadata (copy-sequence (cdr session)))
         (worker-index (make-hash-table :test #'equal)))
    (cl-labels
        ((finish (err)
           (if finished
               (when err (signal (car err) (cdr err)))
             (setq finished t)
             (when (eq token (gethash key agent-log--render-generations))
               (remhash key agent-log--render-generations))
             (condition-case cleanup-error
                 (when directory (delete-directory directory t))
               (error (setq err (or err cleanup-error))))
             (funcall callback err)))
         (launch (index-only)
           (let ((state-file
                  (agent-log--render-worker-state-file
                   (cons (car session) metadata) worker-index directory
                   (not defer-index-write) index-only))
                 (default-directory temporary-file-directory))
             (make-process
              :name (format "agent-log-render-%s" (car session))
              :buffer nil :noquery t :connection-type 'pipe
              :command (agent-log--summary-worker-command state-file)
              :sentinel
              (lambda (process _event)
                (when (and (memq (process-status process) '(exit signal))
                           (not (process-get process 'agent-log-finished)))
                  (process-put process 'agent-log-finished t)
                  (complete process))))))
         (complete (process)
           (let ((agent-log-rendered-directory rendered-directory))
             (condition-case err
                 (progn
                   (unless (eq token (gethash key agent-log--render-generations))
                     (signal 'agent-log--render-superseded nil))
                   (agent-log--publish-worker-render
                    process (cons (car session) metadata) state
                    worker-index directory render-index defer-index-write
                    index-state)
                   (finish nil))
               (agent-log--index-changed
                (if (>= retries 3)
                    (finish err)
                  (condition-case retry-error
                      (progn
                        (cl-incf retries)
                        (setq index-state (agent-log--index-file-state))
                        (launch t))
                    (error (finish retry-error)))))
               (error (finish err))))))
      (condition-case err
          (progn
            (setq directory (make-temp-file "agent-log-render-" t)
                  state (file-attribute-file-identifier
                         (file-attributes (plist-get metadata :file))))
            (puthash key token agent-log--render-generations)
            (setq render-index (or index (make-hash-table :test #'equal))
                  index-state (agent-log--index-file-state)
                  metadata (plist-put metadata :backend
                                      (or (plist-get metadata :backend)
                                          (agent-log--default-backend))))
            (puthash (car session)
                     (copy-tree (gethash (car session) render-index)) worker-index)
            (launch nil))
        (error (finish err))))))

(defun agent-log--render-worker-state-file
    (session index directory prepare-index &optional index-only)
  "Write a worker for SESSION with summary INDEX under DIRECTORY.
When PREPARE-INDEX is non-nil, also stage the updated archive index.
When INDEX-ONLY is non-nil, reuse the previously staged render.
Return the private state file path."
  (let* ((file (expand-file-name "worker.el" directory))
         (backend (plist-get (cdr session) :backend))
         (feature (alist-get (agent-log-backend-key backend)
                             agent-log-backends)))
    (unless feature
      (error "No registered feature for backend %s"
             (agent-log-backend-key backend)))
    (with-temp-file file
      (let ((print-length nil) (print-level nil))
        (prin1
         `(let ((result
                 (condition-case err
                     (progn
                       (setq load-path ',load-path load-prefer-newer t)
                       (require 'agent-log)
                       (require ',feature)
                       ,@(when (featurep 'agent-log-redact)
                           '((require 'agent-log-redact)))
                       ,@(agent-log--render-worker-settings)
                       (agent-log--prepare-worker-render
                        ',session ',index ,directory ,prepare-index ,index-only))
                   (error (list :ok nil :error err)))))
            (with-temp-file ,(expand-file-name "result.el" directory)
              (let ((print-length nil) (print-level nil))
                (prin1 result (current-buffer)))))
         (current-buffer))))
    file))

(defun agent-log--prepare-worker-render
    (session index directory prepare-index index-only)
  "Prepare SESSION output in DIRECTORY using summary INDEX.
When PREPARE-INDEX is non-nil, read and stage the complete disk index.
When INDEX-ONLY is non-nil, reuse the staged render after verifying
that its summary still matches the current disk index."
  (let* ((session-id (car session))
         (index (if prepare-index (agent-log--read-index-strict) index))
         (entry (gethash session-id index))
         (summary (agent-log--rendered-summary-text session-id index))
         (previous (when index-only
                     (with-temp-buffer
                       (insert-file-contents
                        (expand-file-name "result.el" directory))
                       (read (current-buffer)))))
         (pending (or index-only
                      (not prepare-index)
                      (agent-log--pending-sessions (list session) index)))
         (render
          (cond
           (index-only
            (unless (equal summary (plist-get previous :summary))
              (signal 'agent-log--summary-changed nil))
            (plist-get previous :render))
           (pending
            (agent-log--render-to-file
             session-id (cdr session) index directory))
           (t (agent-log--render-fields entry)))))
    (when (and prepare-index pending)
      (agent-log--stage-render-index session-id render directory index))
    (list :ok t :render render :entry entry :summary summary
          :skipped (if index-only (plist-get previous :skipped) (not pending)))))

(defun agent-log--stage-render-index (session-id render directory index)
  "Stage INDEX with the update for SESSION-ID and RENDER under DIRECTORY."
  (let ((index (copy-hash-table index)))
    (puthash session-id (copy-tree (gethash session-id index)) index)
    (agent-log--index-merge index session-id render)
    (let ((agent-log-rendered-directory directory))
      (agent-log--write-index index))))

(defun agent-log--publish-worker-render
    (process session state worker-index directory index defer-index-write
             index-state)
  "Publish PROCESS output for SESSION if its log is still the same file.
STATE identifies the file it was when the worker started.  The log may
have grown: the render says how far it goes, and the rest can follow.
WORKER-INDEX is the summary snapshot used by the worker in DIRECTORY.
INDEX and DEFER-INDEX-WRITE control publication of render index fields.
INDEX-STATE is the disk index state captured before starting the worker."
  (unless (and (eq (process-status process) 'exit)
               (zerop (process-exit-status process)))
    (error "Render worker failed (exit %s)" (process-exit-status process)))
  (let* ((response (with-temp-buffer
                     (insert-file-contents
                      (expand-file-name "result.el" directory))
                     (read (current-buffer))))
         (result (plist-get response :render)))
    (unless (plist-get response :ok)
      (let ((err (plist-get response :error)))
        (signal (car err) (cdr err))))
    (unless (and (stringp (plist-get result :file))
                 (numberp (plist-get result :jsonl-size)))
      (error "Invalid render worker result"))
    (let ((attributes (file-attributes (plist-get (cdr session) :file))))
      (unless (and attributes
                   (equal state (file-attribute-file-identifier attributes))
                   (>= (file-attribute-size attributes)
                       (plist-get result :jsonl-size)))
        (signal 'agent-log--source-changed nil)))
    (when (and defer-index-write
               (not (equal
                     (agent-log--rendered-summary-text (car session) worker-index)
                     (agent-log--rendered-summary-text (car session)))))
      (signal 'agent-log--summary-changed nil))
    (unless (or defer-index-write
                (equal index-state (agent-log--index-file-state)))
      (signal 'agent-log--index-changed nil))
    (unless defer-index-write
      (puthash (car session) (plist-get response :entry) index))
    (if (plist-get response :skipped)
        (plist-get result :file)
      (agent-log--ensure-rendered
       (car session) (cdr session) index defer-index-write
       (cons (expand-file-name "rendered.md" directory) result)
       (unless defer-index-write (expand-file-name "_index.el" directory))))))

(defun agent-log--render-worker-settings ()
  "Return forms restoring rendering and redaction options in a worker."
  (let (forms)
    (dolist (variable '(agent-log-directory
                        agent-log-rendered-directory
                        agent-log-group-by-project
                        agent-log-slug-max-length
                        agent-log-timestamp-format
                        agent-log-max-tool-input-length
                        agent-log-max-tool-result-length
                        agent-log-redact-enabled
                        agent-log-redact-patterns
                        agent-log-redact-extra-patterns
                        agent-log-redact-allowlist
                        agent-log-redact-hash-salt))
      (when (boundp variable)
        (push `(setq ,variable ',(symbol-value variable)) forms)))
    (nreverse forms)))

(defun agent-log--activate-mode ()
  "Activate `agent-log-mode' with parent mode hooks suppressed.
Suppresses `markdown-mode-hook' and `markdown-view-mode-hook' (which
may set up editing-oriented features inappropriate for a read-only
rendered buffer) and flycheck's global-mode hook (which would try to
lint the rendered Markdown as if it were a source file, triggering
spurious checker errors and background processes)."
  (let ((markdown-mode-hook nil)
        (markdown-view-mode-hook nil)
        (after-change-major-mode-hook
         (remq 'flycheck-global-mode-enable-in-buffers
               after-change-major-mode-hook)))
    (agent-log-mode)))

;;;;; Index file

(defun agent-log--index-file ()
  "Return the path to the rendered-directory index file."
  (expand-file-name "_index.el" agent-log-rendered-directory))

(defvar agent-log--index-cache nil
  "Parsed rendered index, or nil when no read has been cached.")

(defvar agent-log--index-cache-state nil
  "Index file state (SIZE . MTIME) that `agent-log--index-cache' describes.")

(defun agent-log--read-index ()
  "Return the index hash table, reading it from disk when it has changed.
The parsed table is cached against the index file's size and
modification time, so a browse that consults the index several times
parses the multi-megabyte file once, and a write by another process
invalidates the cache.  Callers that mutate the table write it back
with `agent-log--write-index', which keeps the cache current.  Returns
an empty hash table if the file does not exist or is corrupt."
  (let ((state (agent-log--index-file-state)))
    (if (and agent-log--index-cache
             state
             (equal state agent-log--index-cache-state))
        agent-log--index-cache
      (let ((index (agent-log--read-index-from-disk)))
        (setq agent-log--index-cache index
              agent-log--index-cache-state state)
        index))))

(defun agent-log--read-index-from-disk ()
  "Parse the index hash table from disk, bypassing the cache.
Returns an empty hash table if the file does not exist or is corrupt."
  (let ((file (agent-log--index-file)))
    (condition-case err
        (if (file-exists-p file)
            (let ((obj (with-temp-buffer
                         (let ((coding-system-for-read 'utf-8-emacs-unix))
                           (insert-file-contents file))
                         (read (current-buffer)))))
              (if (hash-table-p obj) obj
                (message "agent-log: index file corrupt (not a hash table), rebuilding")
                (make-hash-table :test #'equal)))
          (make-hash-table :test #'equal))
      (error
       (message "agent-log: failed to read index: %s" (error-message-string err))
       (make-hash-table :test #'equal)))))

(defun agent-log--read-index-strict ()
  "Read the rendered index, signaling if it is malformed.
An absent index is valid and returns an empty hash table.  Destructive
reconciliation uses this reader so corruption cannot be mistaken for
an empty index and then written back over the original."
  (let ((file (agent-log--index-file)))
    (if (not (file-exists-p file))
        (make-hash-table :test #'equal)
      (let ((object
             (with-temp-buffer
               (let ((coding-system-for-read 'utf-8-emacs-unix))
                 (insert-file-contents file))
               (read (current-buffer)))))
        (unless (hash-table-p object)
          (error "Agent Log rendered index is not a hash table: %s" file))
        object))))

(defun agent-log--write-index (index)
  "Write INDEX hash table to disk atomically.
Writes to a temporary file first, then renames to avoid corruption
if Emacs crashes mid-write."
  (let* ((file (agent-log--index-file))
         (dir (file-name-directory file)))
    (make-directory dir t)
    (let ((tmp (make-temp-file (expand-file-name "_index-tmp" dir) nil ".el")))
      (condition-case err
          (progn
            (let ((coding-system-for-write 'utf-8-emacs-unix))
              (with-temp-file tmp
                (let ((print-level nil)
                      (print-length nil))
                  (prin1 index (current-buffer))
                  (insert "\n"))))
            (rename-file tmp file t)
            (setq agent-log--index-cache index
                  agent-log--index-cache-state (agent-log--index-file-state)))
        (error
         (ignore-errors (delete-file tmp))
         (signal (car err) (cdr err)))))))

(defun agent-log--index-merge (index session-id props)
  "Merge PROPS into the INDEX entry for SESSION-ID.
Existing properties not in PROPS are preserved."
  (let ((existing (or (gethash session-id index) '())))
    (cl-loop for (key val) on props by #'cddr
             do (setq existing (plist-put existing key val)))
    (puthash session-id existing index)))

(defun agent-log--commit-sync-index (working-index sessions &optional baseline)
  "Commit render properties for SESSIONS from WORKING-INDEX once.
Merge into a fresh disk read so summaries written while rendering are
preserved.  Only `agent-log--render-fields' belong to archive sync.
When BASELINE is non-nil, preserve render fields changed on disk since
that snapshot, so a concurrent sync cannot lose its newer index entry."
  (when sessions
    (let ((fresh-index (agent-log--read-index-strict))
          changed)
      (dolist (session sessions)
        (let* ((session-id (car session))
               (entry (gethash session-id working-index))
               (render (agent-log--render-fields entry)))
          (when (and (stringp (plist-get render :file))
                     (numberp (plist-get render :jsonl-size))
                     (or (null baseline)
                         (equal
                          (agent-log--render-fields
                           (gethash session-id baseline))
                          (agent-log--render-fields
                           (gethash session-id fresh-index)))))
            (agent-log--index-merge fresh-index session-id render)
            (setq changed t))))
      (when changed
        (agent-log--write-index fresh-index)))))

(defun agent-log--render-fields (entry)
  "Return the fields of index ENTRY that describe its rendered file.
They are `:file', its path; `:jsonl-size', the offset in the log just
past the last record it holds; and `:jsonl-turn', the offset where its
last turn starts, or nil when more records can change what comes before
them.  An entry from an older version lacks the last."
  (cl-loop for key in '(:file :jsonl-size :jsonl-turn)
           when (plist-member entry key)
           append (list key (plist-get entry key))))

(defun agent-log--index-update-props (session-id props)
  "Atomically merge PROPS into the disk index entry for SESSION-ID.
Reads the current index from disk, merges PROPS, and writes back,
ensuring concurrent operations do not clobber each other."
  (let ((index (agent-log--read-index)))
    (agent-log--index-merge index session-id props)
    (agent-log--write-index index)))


;;;;; Session one-liners

(defvar agent-log--session-oneline-cache nil
  "Hash table mapping a session id to its stored one-line summary.
Nil until `agent-log-refresh-session-onelines' first fills it.  Holds
only the one-line summaries, not whole index entries, so consumers that
want a label do not carry the entire index in memory.")

(defvar agent-log--session-name-cache nil
  "Hash table mapping a session id to the name its summary gave it.
Filled together with `agent-log--session-oneline-cache'.")

(defvar agent-log-session-onelines-refreshed-hook nil
  "Hook run after `agent-log-refresh-session-onelines' rebuilt the cache.")

(defvar agent-log--session-oneline-cache-state nil
  "File state the one-line summary cache was built from.
A cons (SIZE . MTIME) of the index file, or nil when the cache has
never been filled.")

(defun agent-log--index-file-state ()
  "Return (SIZE . MTIME) for the index file, or nil when it is absent."
  (when-let* ((attributes (file-attributes (agent-log--index-file))))
    (cons (file-attribute-size attributes)
          (file-attribute-modification-time attributes))))

(defun agent-log-session-oneline (session-id)
  "Return the stored one-line summary for SESSION-ID, or nil.
Read the in-memory cache filled by
`agent-log-refresh-session-onelines' and never touch the disk, so
callers on interactive paths pay nothing for the answer.  A session
with no conversation to summarize returns nil rather than the stored
sentinel, and so does a session the cache has not seen."
  (when agent-log--session-oneline-cache
    (let ((oneline (gethash session-id agent-log--session-oneline-cache)))
      (and (stringp oneline)
           (not (equal oneline agent-log--no-conversation-sentinel))
           oneline))))

(defun agent-log-session-name (session-id)
  "Return the short name the summary of SESSION-ID gave it, or nil.
Like `agent-log-session-oneline', read only the in-memory cache."
  (when agent-log--session-name-cache
    (gethash session-id agent-log--session-name-cache)))

(defun agent-log-refresh-session-onelines (&optional force)
  "Rebuild the caches of one-line summaries and names from the index.
Do nothing when the index file's size and modification time are
unchanged since the last rebuild, unless FORCE is non-nil, and nothing
when the index file does not exist.  Signal on a corrupt index, before
the cache and its recorded file state change, so corruption cannot
empty a good cache and then record itself as a successful rebuild.
After a rebuild, run `agent-log-session-onelines-refreshed-hook'.
Return non-nil when the cache was rebuilt."
  (when-let* ((state (agent-log--index-file-state)))
    (when (or force
              (not (equal state agent-log--session-oneline-cache-state)))
      (let ((cache (make-hash-table :test #'equal))
            (names (make-hash-table :test #'equal)))
        (maphash (lambda (session-id entry)
                   (when-let* ((oneline (plist-get entry :summary-oneline)))
                     (puthash session-id oneline cache))
                   (when-let* ((name (plist-get entry :summary-name)))
                     (puthash session-id name names)))
                 (agent-log--read-index-strict))
        (setq agent-log--session-oneline-cache cache
              agent-log--session-name-cache names
              agent-log--session-oneline-cache-state state)
        (run-hooks 'agent-log-session-onelines-refreshed-hook)
        t))))

;;;###autoload
(defun agent-log-repair-rendered-index ()
  "Repair rendered index entries that point into the unknown project.
Each repair re-renders the session from its JSONL file, writes the
Markdown under the project path derived from that file, and updates
the rendered index.  Existing files under the unknown project
directory are left in place."
  (interactive)
  (let ((index (agent-log--read-index))
        (count 0))
    (maphash
     (lambda (session-id entry)
       (when (agent-log--unknown-rendered-entry-p entry)
         (when-let* ((session (agent-log--session-from-id-fast session-id)))
           (agent-log--index-merge
            index session-id
            (agent-log--render-to-file session-id (cdr session)))
           (cl-incf count))))
     index)
    (when (> count 0)
      (agent-log--write-index index))
    (when (called-interactively-p 'interactive)
      (message "agent-log: repaired %d rendered index entr%s"
               count
               (if (= count 1) "y" "ies")))
    count))

(defun agent-log--unknown-rendered-entry-p (entry)
  "Return non-nil when ENTRY points to a rendered unknown-project file."
  (when-let* ((file (plist-get entry :file)))
    (let ((unknown-dir (expand-file-name
                        "unknown" agent-log-rendered-directory)))
      (string-prefix-p (file-name-as-directory (expand-file-name unknown-dir))
                       (expand-file-name file)))))

(defconst agent-log--test-index-entry-ids '("test-sid" "test-session-id")
  "Known fixture IDs that should not persist in a real rendered index.")

;;;###autoload
(defun agent-log-rendered-index-audit ()
  "Return a plist summarizing rendered index summary integrity.
The result separates genuinely missing summaries from sessions marked
as having no conversation, rendered-only historical entries whose JSONL
source is gone, and stale index rows with no existing rendered file."
  (interactive)
  (let ((index (agent-log--read-index))
        (audit '(:total 0
                 :real-summary 0
                 :no-conversation 0
                 :source-present-missing-summary 0
                 :rendered-only-missing-summary 0
                 :stale-index-entry 0
                 :unknown-folder 0
                 :test-index-entry 0)))
    (cl-labels ((inc (key)
                  (setq audit
                        (plist-put audit key
                                   (1+ (or (plist-get audit key) 0))))))
      (maphash
       (lambda (session-id entry)
         (inc :total)
         (when (member session-id agent-log--test-index-entry-ids)
           (inc :test-index-entry))
         (when (agent-log--unknown-rendered-entry-p entry)
           (inc :unknown-folder))
         (pcase (agent-log--rendered-index-summary-state entry)
           ('real-summary (inc :real-summary))
           ('no-conversation (inc :no-conversation))
           ('source-present-missing-summary
            (inc :source-present-missing-summary))
           ('rendered-only-missing-summary
            (inc :rendered-only-missing-summary))
           ('stale-index-entry (inc :stale-index-entry))))
       index))
    (when (called-interactively-p 'interactive)
      (message
       (concat "agent-log index: %d total, %d summarized, %d no-conversation, "
               "%d source-present missing, %d rendered-only missing, "
               "%d stale, %d unknown-folder, %d test")
       (plist-get audit :total)
       (plist-get audit :real-summary)
       (plist-get audit :no-conversation)
       (plist-get audit :source-present-missing-summary)
       (plist-get audit :rendered-only-missing-summary)
       (plist-get audit :stale-index-entry)
       (plist-get audit :unknown-folder)
       (plist-get audit :test-index-entry)))
    audit))

(defun agent-log--rendered-index-summary-state (entry)
  "Return the summary integrity state for rendered index ENTRY."
  (cond
   ((agent-log--session-stored-real-summary-p entry)
    'real-summary)
   ((equal (plist-get entry :summary-oneline)
           agent-log--no-conversation-sentinel)
    'no-conversation)
   (t
    (let ((file (plist-get entry :file)))
      (cond
       ((not (and (stringp file) (file-exists-p file)))
        'stale-index-entry)
       ((let ((source (agent-log--rendered-source-file file)))
          (and source (file-exists-p source)))
        'source-present-missing-summary)
       (t
        'rendered-only-missing-summary))))))

(defun agent-log--rendered-source-file (file)
  "Return the JSONL source path recorded in rendered Markdown FILE."
  (when (and (stringp file) (file-exists-p file))
    (with-temp-buffer
      (insert-file-contents file nil 0
                            (min 5000
                                 (file-attribute-size
                                  (file-attributes file))))
      (goto-char (point-min))
      (when (re-search-forward "^<!-- source: \\(.+\\) -->$" nil t)
        (match-string 1)))))

;;;###autoload
(defun agent-log-clean-test-index-entries ()
  "Remove known stale test fixture entries from the rendered index.
Only entries with known fixture IDs and no existing rendered file are
removed."
  (interactive)
  (let ((index (agent-log--read-index))
        (count 0))
    (dolist (session-id agent-log--test-index-entry-ids)
      (let ((entry (gethash session-id index :agent-log-missing)))
        (unless (eq entry :agent-log-missing)
          (let ((file (plist-get entry :file)))
          (unless (and (stringp file) (file-exists-p file))
            (remhash session-id index)
            (cl-incf count))))))
    (when (> count 0)
      (agent-log--write-index index))
    (when (called-interactively-p 'interactive)
      (message "agent-log: removed %d stale test index entr%s"
               count
               (if (= count 1) "y" "ies")))
    count))

(defun agent-log--rendered-only-summary-candidates (&optional index)
  "Return rendered-only index entries that still need summaries.
Each element is (SESSION-ID . ENTRY).  When INDEX is nil, read the
rendered index from disk."
  (let ((index (or index (agent-log--read-index)))
        candidates)
    (maphash
     (lambda (session-id entry)
       (when (eq (agent-log--rendered-index-summary-state entry)
                 'rendered-only-missing-summary)
         (push (cons session-id entry) candidates)))
     index)
    (nreverse candidates)))

(defun agent-log--rendered-conversation-text (file)
  "Return summary input text extracted from rendered Markdown FILE."
  (with-temp-buffer
    (insert-file-contents file)
    (goto-char (point-min))
    (flush-lines "^<!-- .* -->$")
    (goto-char (point-min))
    (flush-lines "^> \\*\\*Summary\\*\\*:")
    (agent-log--limit-summary-text (string-trim (buffer-string)))))

;;;###autoload
(defun agent-log-backfill-rendered-summaries ()
  "Write existing index summaries into rendered Markdown files.
This does not call an LLM.  It only copies summaries already stored in
the rendered index into existing rendered files that do not yet contain
a summary block."
  (interactive)
  (let ((index (agent-log--read-index))
        (count 0))
    (maphash
     (lambda (session-id entry)
       (when (and (agent-log--session-stored-real-summary-p entry)
                  (plist-get entry :file)
                  (file-exists-p (plist-get entry :file))
                  (not (agent-log--rendered-file-has-summary-p
                        (plist-get entry :file))))
         (agent-log--update-rendered-summary-file session-id index)
         (cl-incf count)))
     index)
    (when (called-interactively-p 'interactive)
      (message "agent-log: backfilled %d rendered summar%s"
               count
               (if (= count 1) "y" "ies")))
    count))

(defun agent-log--rendered-file-has-summary-p (file)
  "Return non-nil when FILE already contains a rendered summary block."
  (with-temp-buffer
    (insert-file-contents file nil 0
                          (min 2000
                               (file-attribute-size
                                (file-attributes file))))
    (goto-char (point-min))
    (re-search-forward "^> \\*\\*Summary\\*\\*:" nil t)))

;;;;; Slug and filepath

(defun agent-log--slugify (text)
  "Convert TEXT to a filename-safe slug.
Lowercases, replaces non-alphanumeric runs with hyphens,
and truncates to `agent-log-slug-max-length'."
  (let* ((slug (downcase (or text "")))
         (slug (replace-regexp-in-string "[^a-z0-9]+" "-" slug))
         (slug (replace-regexp-in-string "\\`-+\\|-+\\'" "" slug))
         (slug (if (> (length slug) agent-log-slug-max-length)
                   (substring slug 0 agent-log-slug-max-length)
                 slug)))
    (if (string-empty-p slug) "untitled" slug)))

(defun agent-log--rendered-filepath (session-id metadata)
  "Return the path of the rendered file for SESSION-ID.
METADATA is a plist.  Its :rendered-file, if any, is the answer, so that
the file keeps its name; else its :timestamp, :project and :display make
up the path."
  (or (plist-get metadata :rendered-file)
      (agent-log--canonical-filepath session-id metadata)))

(defun agent-log--canonical-filepath (session-id metadata)
  "Compute the rendered .md filepath for SESSION-ID.
METADATA is a plist with :timestamp, :project, :display."
  (let* ((ts (plist-get metadata :timestamp))
         (date-str (if (numberp ts)
                       (format-time-string "%Y-%m-%d_%H-%M"
                                           (seconds-to-time (/ ts 1000.0))
                                           t)
                     "unknown"))
         (display (or (plist-get metadata :display) ""))
         (slug (agent-log--slugify display))
         (backend (or (plist-get metadata :backend)
                      (agent-log--default-backend)))
         (backend-key
          (if backend
              (symbol-name (agent-log-backend-key backend))
            "unknown"))
         (safe-backend
          (replace-regexp-in-string "[^[:alnum:]-]+" "-" backend-key))
         (safe-id
          (replace-regexp-in-string
           "[^[:alnum:]-]+" "-" (or session-id "unknown")))
         (project (agent-log--short-project
                   (or (plist-get metadata :project) "")))
         (project-dir (expand-file-name project agent-log-rendered-directory))
         (filename (format "%s_%s--%s--%s.md"
                           date-str slug safe-backend safe-id))
         (rendered-path (expand-file-name filename project-dir)))
    (unless (agent-log--path-under-directory-p
             rendered-path agent-log-rendered-directory)
      (error "Refusing rendered path outside archive root: %s"
             rendered-path))
    rendered-path))

(defun agent-log--iso-to-epoch-ms (ts)
  "Convert ISO 8601 timestamp TS to epoch milliseconds."
  (condition-case nil
      (truncate
       (* (float-time
           (if (fboundp 'parse-iso8601-time-string)
               (parse-iso8601-time-string ts)
             (date-to-time ts)))
          1000))
    (error nil)))

;;;;; Render to file

(defun agent-log--render-front-matter
    (session-id jsonl-file jsonl-size &optional backend)
  "Generate front matter comments for a rendered file.
SESSION-ID is the UUID, JSONL-FILE the source path, JSONL-SIZE how many
bytes of it are rendered, and BACKEND its backend."
  (format (concat "<!-- session: %s -->\n"
                  "<!-- backend: %s -->\n"
                  "<!-- source: %s -->\n"
                  "<!-- rendered: %s -->\n"
                  "<!-- jsonl-size: %d -->\n\n")
          session-id
          (if backend
              (agent-log-backend-key backend)
            "unknown")
          jsonl-file
          (format-time-string "%Y-%m-%dT%H:%M:%S")
          (or jsonl-size 0)))

(defun agent-log--extract-session-metadata-from-entries (entries)
  "Extract project and date from ENTRIES as a plist.
Returns (:project SHORT-NAME :date DATE-STRING)."
  (let* ((progress (agent-log--find-progress-entry entries))
         (timestamp (agent-log--find-session-timestamp entries))
         (date (when timestamp
                 (agent-log--format-iso-timestamp timestamp)))
         (project (when progress (or (plist-get progress :cwd) ""))))
    (list :project (agent-log--short-project (or project ""))
          :date (or date "unknown"))))

(defun agent-log--render-to-file
    (session-id metadata &optional index staging-directory)
  "Render the log of SESSION-ID to a Markdown file.
METADATA is a plist with :file, :timestamp, :project and :display, and
with :rendered-file when the path is not to be computed from them.
When INDEX is non-nil, reuse it for summary lookup.
With STAGING-DIRECTORY, write rendered.md there but return the intended
canonical path without modifying it.
Return a plist as `agent-log--render-fields' does."
  (let* ((jsonl-file (plist-get metadata :file))
         (backend (or (plist-get metadata :backend)
                      (agent-log--default-backend)))
         (log (agent-log--read-log jsonl-file))
         (entries (agent-log--metadata-records backend (car log)))
         (turns (agent-log--turns (car log) backend))
         (parsed-metadata (agent-log--merge-render-metadata
                           (agent-log--metadata-from-entries
                            jsonl-file backend entries)
                           (agent-log--metadata-fallback-from-file
                            backend jsonl-file)))
         (effective-metadata (agent-log--merge-render-metadata
                              metadata parsed-metadata))
         (rendered-path (agent-log--rendered-filepath
                         session-id effective-metadata))
         (write-path (if staging-directory
                         (expand-file-name "rendered.md" staging-directory)
                       rendered-path))
         (session-meta (agent-log--extract-session-metadata-from-entries
                        entries))
         (coding-system-for-write 'utf-8-unix))
    (when (and (file-exists-p rendered-path)
               (not (agent-log--rendered-owner-matches-p
                     rendered-path session-id backend)))
      (error "Refusing to overwrite rendered path owned by another file: %s"
             rendered-path))
    (make-directory (file-name-directory write-path) t)
    (with-temp-file write-path
      (insert (agent-log--render-front-matter
               session-id jsonl-file (cdr log) backend))
      (let ((project (plist-get session-meta :project)))
        (when (equal project "unknown")
          (setq project (agent-log--short-project
                         (or (plist-get effective-metadata :project) ""))))
        (insert (format "# Session: %s — %s\n\n"
                        project
                        (plist-get session-meta :date))))
      (when-let* ((summary
                   (agent-log--rendered-summary-text session-id index)))
        (insert summary))
      (insert (agent-log--render-turns turns backend)))
    (list :file rendered-path
          :jsonl-size (cdr log)
          ;; Until there is a message, the header and the name of the file
          ;; depend on what comes next.
          :jsonl-turn (and (agent-log--find-first-message entries)
                           (agent-log--last-turn-start turns)))))

(defun agent-log--last-turn-start (turns)
  "Return the offset in their log where the last of TURNS starts, or nil."
  (plist-get (car (last turns)) :log-start))

(defun agent-log--rendered-summary-text (session-id &optional index)
  "Return rendered summary Markdown for SESSION-ID, or nil.
When INDEX is non-nil, use it instead of reading the rendered index
from disk."
  (let* ((entry (gethash session-id (or index (agent-log--read-index))))
         (summary (when (agent-log--session-stored-real-summary-p entry)
                    (plist-get entry :summary))))
    (when (and (stringp summary)
               (not (string-empty-p (string-trim summary))))
      (format "> **Summary**: %s\n\n"
              (agent-log--normalize-whitespace summary)))))

(defun agent-log--ensure-rendered
    (session-id metadata &optional index defer-index-write prepared-render
                prepared-index)
  "Ensure SESSION-ID has an up-to-date rendered .md file.
METADATA is a plist with :file, :timestamp, :project, :display.
When INDEX is non-nil, use and update that hash table.  When
DEFER-INDEX-WRITE is non-nil, merge into INDEX without writing it;
archive sync commits the shared index once at the end.
PREPARED-RENDER, when non-nil, is a render to publish instead of parsing
and rendering in this Emacs: a cons of the path where it is staged and a
plist as `agent-log--render-fields' returns it.
PREPARED-INDEX is an optional staged index file to publish without
serializing the full index in this Emacs.
Returns the path to the rendered file."
  (let* ((index (or index (agent-log--read-index)))
         (index-entry (gethash session-id index))
         (rendered-path (plist-get index-entry :file))
         (desired-path (if prepared-render
                           (plist-get (cdr prepared-render) :file)
                         (agent-log--rendered-filepath session-id metadata)))
         (jsonl-file (plist-get metadata :file))
         (backend (or (plist-get metadata :backend)
                      (agent-log--default-backend)))
         (current (agent-log--rendered-current-p
                   index-entry session-id backend jsonl-file)))
    (when (and (file-exists-p desired-path)
               (not (agent-log--rendered-owner-matches-p
                     desired-path session-id backend)))
      (error "Canonical rendered path belongs to another session: %s"
             desired-path))
    (if (and current (agent-log--same-path-p rendered-path desired-path))
        rendered-path
      (let* ((live-buffers (agent-log--rendered-live-buffers
                            session-id rendered-path desired-path))
             (can-move (and current
                            (agent-log--path-under-directory-p
                             rendered-path agent-log-rendered-directory)))
             (result
              (cond
               (can-move
                (make-directory (file-name-directory desired-path) t)
                ;; Keep the indexed, up-to-date artifact as the authority.
                ;; Copy before changing the index so a later failure can
                ;; only leave an extra copy.
                (copy-file rendered-path desired-path t t t t)
                (plist-put (agent-log--render-fields index-entry)
                           :file desired-path))
               (prepared-render
                (make-directory (file-name-directory desired-path) t)
                (copy-file (car prepared-render) desired-path t)
                (cdr prepared-render))
               (t (agent-log--render-to-file session-id metadata index)))))
        (if defer-index-write
            (agent-log--index-merge index session-id result)
          (if prepared-index
              (agent-log--publish-render-index
               prepared-index index session-id result)
            (agent-log--index-update-props session-id result)))
        (dolist (buffer live-buffers)
          (with-current-buffer buffer
            (agent-log--retarget-rendered-buffer metadata result)))
        (when (and rendered-path
                   (file-exists-p rendered-path)
                   (not (agent-log--same-path-p rendered-path
                                                (plist-get result :file)))
                   (agent-log--path-under-directory-p
                    rendered-path agent-log-rendered-directory)
                   (agent-log--rendered-matches-session-p
                    rendered-path session-id backend jsonl-file))
          (agent-log--trash-rendered-file rendered-path))
        (plist-get result :file)))))

(defun agent-log--publish-render-index (file index session-id render)
  "Publish staged index FILE and update cached INDEX for SESSION-ID.
RENDER is a plist as `agent-log--render-fields' returns it."
  (make-directory agent-log-rendered-directory t)
  (let* ((cache (and (equal agent-log--index-cache-state
                                  (agent-log--index-file-state))
                     agent-log--index-cache))
         (target (agent-log--index-file))
         (temporary (make-temp-file
                     (expand-file-name "_index-tmp"
                                       (file-name-directory target)))))
    (unwind-protect
        (progn
          (copy-file file temporary t)
          (rename-file temporary target t)
          (agent-log--index-merge index session-id render)
          (when cache
            (agent-log--index-merge cache session-id render))
          (setq agent-log--index-cache cache
                agent-log--index-cache-state (and cache (agent-log--index-file-state))))
      (when (file-exists-p temporary)
        (delete-file temporary)))))

(defun agent-log--rendered-live-buffers (session-id old-path new-path)
  "Return live buffers for SESSION-ID visiting OLD-PATH or NEW-PATH.
Reject modified buffers before rendering can replace their contents."
  (let (buffers)
    (dolist (buffer (buffer-list))
      (with-current-buffer buffer
        (when (and (equal agent-log--session-id session-id)
                   agent-log--rendered-file
                   (or (agent-log--same-path-p agent-log--rendered-file old-path)
                       (agent-log--same-path-p agent-log--rendered-file new-path)))
          (when (buffer-modified-p)
            (error "Rendered session buffer has unsaved changes: %s"
                   (buffer-name)))
          (push buffer buffers))))
    buffers))

(defun agent-log--retarget-rendered-buffer (metadata render)
  "Make the current buffer show RENDER of the session METADATA describes.
RENDER is a plist as `agent-log--render-fields' returns it.  Move the
file association and source watcher together so updates cannot recreate
an obsolete rendered path."
  (let ((watching agent-log--watcher))
    (agent-log--stop-watcher)
    (setq agent-log--source-file (plist-get metadata :file)
          agent-log--session-project (plist-get metadata :project)
          agent-log--backend (or (plist-get metadata :backend)
                                 (agent-log--default-backend)))
    (agent-log--load-render render)
    (when agent-log--render-state
      (setq agent-log--render-state 'done))
    (when watching
      (agent-log--start-watcher))))

(defun agent-log--load-render (render)
  "Replace the text of the current buffer with the file RENDER describes.
RENDER is a plist as `agent-log--render-fields' returns it.  Point stays
where it was, or at the end if it was there."
  (let ((file (plist-get render :file))
        (inhibit-read-only t)
        (at-end (= (point) (point-max))))
    (save-restriction
      (widen)
      (unless (agent-log--same-path-p buffer-file-name file)
        (let ((change-major-mode-with-file-name nil))
          (set-visited-file-name file t)))
      (set-visited-file-modtime)
      (let ((coding-system-for-read 'utf-8-unix))
        (insert-file-contents file nil nil nil t))
      (when at-end
        (goto-char (point-max)))
      (set-visited-file-modtime)
      (set-buffer-modified-p nil)
      (setq agent-log--rendered-file file)
      (agent-log--set-offsets render)
      (agent-log--collapse-as-configured))))

(defun agent-log--set-offsets (render)
  "Set how much of its log the current buffer shows, as RENDER says.
RENDER is a plist as `agent-log--render-fields' returns it."
  (setq agent-log--file-offset (plist-get render :jsonl-size)
        agent-log--turn-offset (plist-get render :jsonl-turn)))

(defun agent-log--rendered-front-matter (file)
  "Return Agent Log front matter from rendered Markdown FILE.
The result contains :session, :backend, and :source.  Return nil for
files Agent Log does not manage."
  (condition-case nil
      (with-temp-buffer
        (insert-file-contents file nil 0 4096)
        (goto-char (point-min))
        (when (re-search-forward "^<!-- session: \\(.+\\) -->$" nil t)
          (let ((session-id (match-string-no-properties 1))
                backend
                source)
            (goto-char (point-min))
            (when (re-search-forward "^<!-- backend: \\(.+\\) -->$" nil t)
              (setq backend (match-string-no-properties 1)))
            (goto-char (point-min))
            (when (re-search-forward "^<!-- source: \\(.+\\) -->$" nil t)
              (setq source (match-string-no-properties 1)))
            (when source
              (list :session session-id :backend backend :source source)))))
    (error nil)))

(defun agent-log--path-under-directory-p (file directory)
  "Return non-nil when FILE is under DIRECTORY.
Existing paths are compared by their true names so symlinks cannot
escape DIRECTORY.  A lexical comparison is used only for paths that do
not yet exist."
  (let ((file (expand-file-name file))
        (directory (file-name-as-directory (expand-file-name directory))))
    (if (and (file-exists-p file)
             (file-exists-p directory))
        (file-in-directory-p (file-truename file)
                             (file-truename directory))
      (string-prefix-p directory file))))

(defun agent-log--backend-for-source-file (source-file backends)
  "Return the member of BACKENDS that owns SOURCE-FILE, or nil."
  (seq-find
   (lambda (backend)
     (seq-some
      (lambda (directory)
        (agent-log--path-under-directory-p source-file directory))
      (agent-log--backend-source-directories backend)))
   backends))

(defun agent-log--rendered-owner-key (front-matter backends)
  "Return the backend/session owner key for FRONT-MATTER.
Infer a legacy artifact's backend from its source path using BACKENDS."
  (when-let* ((session-id (plist-get front-matter :session))
              (source (plist-get front-matter :source)))
    (let* ((backend-name (plist-get front-matter :backend))
           (source-backend
            (agent-log--backend-for-source-file source backends))
           (tagged-backend
            (and backend-name
                 (seq-find
                  (lambda (candidate)
                    (string=
                     (symbol-name (agent-log-backend-key candidate))
                     backend-name))
                  backends))))
      ;; Source ownership is the destructive authority.  A tag may
      ;; confirm it but may never override a different or unknown source.
      (when (and source-backend
                 (or (null backend-name)
                     (eq source-backend tagged-backend)))
        (cons (agent-log-backend-key source-backend) session-id)))))

(defun agent-log--rendered-owner-matches-p (file session-id backend)
  "Return non-nil when rendered FILE belongs to SESSION-ID and BACKEND."
  (when-let* ((front-matter (agent-log--rendered-front-matter file)))
    (equal (agent-log--rendered-owner-key front-matter (list backend))
           (cons (agent-log-backend-key backend) session-id))))

(defun agent-log--rendered-matches-session-p
    (file session-id backend source-file)
  "Return non-nil when FILE exactly represents a canonical session.
SESSION-ID, BACKEND, and SOURCE-FILE together define that identity."
  (when-let* ((front-matter (agent-log--rendered-front-matter file))
              (rendered-source (plist-get front-matter :source)))
    (and
     (equal (agent-log--rendered-owner-key front-matter (list backend))
            (cons (agent-log-backend-key backend) session-id))
     (agent-log--same-path-p rendered-source source-file))))

(defun agent-log--trash-rendered-file (file)
  "Move generated rendered FILE to the operating system trash."
  (when (file-exists-p file)
    (unless (and (agent-log--path-under-directory-p
                  file agent-log-rendered-directory)
                 (agent-log--rendered-front-matter file))
      (error "Refusing to trash unmanaged rendered path: %s" file))
    (move-file-to-trash file)))

(defun agent-log--same-path-p (a b)
  "Return non-nil when path strings A and B name the same lexical path."
  (and (stringp a) (stringp b)
       (string= (expand-file-name a) (expand-file-name b))))

(defun agent-log--open-rendered (session-id metadata)
  "Open the rendered .md file for SESSION-ID.
METADATA is a plist with :file, :timestamp, :project, :display."
  (let* ((rendered-path (agent-log--ensure-rendered session-id metadata))
         (render (gethash session-id (agent-log--read-index)))
         (buf (or (find-buffer-visiting rendered-path)
                  (let ((coding-system-for-read 'utf-8-unix))
                    (find-file-noselect rendered-path)))))
    (with-current-buffer buf
      (agent-log--stop-watcher)
      (agent-log--activate-mode)
      (setq agent-log--source-file (plist-get metadata :file)
            agent-log--session-id session-id
            agent-log--rendered-file rendered-path
            agent-log--session-project (plist-get metadata :project)
            agent-log--backend (or (plist-get metadata :backend)
                                   (agent-log--default-backend)))
      (if (not (verify-visited-file-modtime))
          (agent-log--load-render render)
        (agent-log--set-offsets render)
        (agent-log--collapse-as-configured))
      (agent-log--maybe-insert-summary session-id)
      (goto-char (point-min))
      (set-buffer-modified-p nil)
      (when agent-log-live-update
        (agent-log--start-watcher)))
    (pop-to-buffer buf)))

;;;;; Session browser

(defun agent-log--browse-flat (sessions)
  "Present all SESSIONS in a single `completing-read'."
  (agent-log--maybe-start-auto-summary-sweep-for-sessions sessions)
  (let* ((candidates (agent-log--build-candidates sessions))
         (selected (agent-log--completing-read
                    (agent-log--browser-prompt "Session: ") candidates))
         (value (alist-get selected candidates nil nil #'equal))
         (session-id (car value))
         (metadata (cdr value)))
    (agent-log--open-rendered session-id metadata)))

(defun agent-log--browser-prompt (prompt)
  "Return PROMPT preceded by any active backend's browser notice.
The prompt carries the notice because the minibuffer hides echo-area
messages for as long as the user is choosing."
  (let ((notices (delq nil (mapcar #'agent-log--backend-browser-notice
                                   (agent-log--active-backend-instances)))))
    (if notices
        (concat (propertize (format "[%s] " (string-join notices "; "))
                            'face 'warning)
                prompt)
      prompt)))

(defun agent-log--browse-grouped (sessions)
  "Present SESSIONS grouped by project: first pick project, then session."
  (let* ((grouped (agent-log--group-by-project sessions))
         (project-names (mapcar #'car grouped))
         (project (agent-log--completing-read
                   (agent-log--browser-prompt "Project: ") project-names))
         (project-sessions (alist-get project grouped nil nil #'equal)))
    (agent-log--maybe-start-auto-summary-sweep-for-sessions project-sessions)
    (let* ((candidates (agent-log--build-candidates project-sessions))
           (selected (agent-log--completing-read
                      (agent-log--browser-prompt "Session: ") candidates))
           (value (alist-get selected candidates nil nil #'equal))
           (session-id (car value))
           (metadata (cdr value)))
      (agent-log--open-rendered session-id metadata))))

(defun agent-log--maybe-start-auto-summary-sweep-for-sessions (sessions)
  "Start a background summary sweep if SESSIONS include missing summaries."
  (when (agent-log--sessions-missing-usable-summary-p sessions)
    (agent-log--maybe-start-auto-summary-sweep sessions)))

(defun agent-log--sessions-missing-usable-summary-p (sessions)
  "Return non-nil if any session in SESSIONS lacks a usable summary."
  (let ((index (agent-log--read-index)))
    (not (null (agent-log--sessions-needing-summary sessions index)))))

(defun agent-log--completing-read (prompt collection)
  "Read from COLLECTION with PROMPT, preserving display order.
Keep the completion context alive if the launching buffer is killed
while the minibuffer is active."
  (with-temp-buffer
    (completing-read prompt
                     (agent-log--preserve-order-table collection)
                     nil t)))

(defun agent-log--group-by-project (sessions)
  "Group SESSIONS into an alist of (project-name . sessions).
Groups by the full :project path so sessions that share a
project stay together even across file directories.
Projects are sorted by most recent session timestamp."
  (let ((groups (make-hash-table :test #'equal)))
    (dolist (session sessions)
      (let* ((project (or (plist-get (cdr session) :project) ""))
             (existing (gethash project groups)))
        (puthash project (append existing (list session)) groups)))
    (let* ((full-paths (hash-table-keys groups))
           (display-names (agent-log--unique-project-names full-paths))
           result)
      (maphash (lambda (project group-sessions)
                 (let ((name (cdr (assoc project display-names))))
                   (push (cons name (agent-log--sort-sessions group-sessions))
                         result)))
               groups)
      ;; Sort by most recent session according to the selected sort key.
      ;; Each element is (project (sid . plist) ...), so cadr is the
      ;; first session and cdadr is its metadata plist.
      (sort result (lambda (a b)
                     (agent-log--timestamp>
                      (agent-log--session-sort-value (cadr a))
                      (agent-log--session-sort-value (cadr b))))))))

(defun agent-log--build-candidates (sessions)
  "Build an alist of (display-string . (session-id . metadata)) from SESSIONS."
  (let* ((index (agent-log--read-index))
         (icons (agent-log--backend-icons sessions))
         (live-states (agent-log--session-live-states sessions))
         (live-width (agent-log--max-live-tag-width live-states))
         (size-width (agent-log--max-session-size-width sessions))
         ;; Each row's description before truncation: the one-line
         ;; summary when the index has one, else the quoted first prompt.
         ;; Only summaries limit how far the project column may grow.
         (descriptions
          (mapcar
           (lambda (session)
             (if-let* ((entry (gethash (car session) index))
                       (oneline (plist-get entry :summary-oneline)))
                 (cons 'summary oneline)
               (cons 'prompt (agent-log--normalize-whitespace
                              (plist-get (cdr session) :display)))))
           sessions))
         ;; Icon column: SVG renders as 1 char, text fallback is typically 2.
         (icon-width (if (image-type-available-p 'svg) 1 2))
         ;; icon + gap + live tag + date + size + inter-column gaps,
         ;; plus the trailing column reserved after the summary
         (other-cols (+ icon-width 1 live-width 16 2 2 size-width 2 1))
         (proj-width (agent-log--project-column-width
                      sessions
                      (- (frame-width) other-cols
                         (agent-log--max-description-width descriptions))))
         ;; Ensure the summary column is wide enough to be useful even
         ;; in narrow frames; below ~20 chars summaries become unreadable.
         (summary-width (max 20 (- (frame-width) other-cols proj-width)))
         (fmt (format "%%s  %%s  %%%ds  %%s" size-width)))
    (cl-loop
     for session in sessions
     for live in live-states
     for description in descriptions
     collect
     (let* ((session-id (car session))
            (meta (cdr session))
            (backend (plist-get meta :backend))
            (icon (if backend (gethash backend icons "") ""))
            (live-tag (agent-log--live-tag live live-width))
            (ts (agent-log--session-sort-value session))
            (date (agent-log--format-epoch-ms ts))
            (project (agent-log--project-field
                      (plist-get meta :project) proj-width))
            (size (agent-log--session-size-label meta))
            (text (cdr description))
            (body (format fmt date project size
                          (if (eq (car description) 'summary)
                              (agent-log--truncate-string text summary-width)
                            (concat "\"" (agent-log--truncate-string
                                          text (- summary-width 2))
                                    "\""))))
            (label (concat icon " " live-tag body)))
       (cons label (cons session-id meta))))))

(defun agent-log--max-description-width (descriptions)
  "Return the summary-column width that shows every summary in DESCRIPTIONS whole.
Each element is (KIND . TEXT), where KIND is `summary' or `prompt'.
Only summaries count: a prompt stands in for a summary not yet
generated, can be arbitrarily long, and is truncated regardless, so
letting it reserve width would keep the project column narrow for no
gain."
  (let ((max-w 0))
    (dolist (description descriptions max-w)
      (when (eq (car description) 'summary)
        (let ((w (length (cdr description))))
          (when (> w max-w) (setq max-w w)))))))

(defun agent-log--backend-icons (sessions)
  "Return backend icons for SESSIONS, rendering each distinct backend once."
  (let ((icons (make-hash-table :test #'eq)))
    (dolist (session sessions)
      (when-let* ((backend (plist-get (cdr session) :backend))
                  ((eq (gethash backend icons 'missing) 'missing)))
        (puthash backend (agent-log--backend-icon backend) icons)))
    icons))

(defun agent-log--project-field (project width)
  "Return PROJECT's browser label padded or abbreviated to WIDTH columns.
Padding and abbreviation both work in display columns, so the columns
after this one line up even for names that are wider than they are long."
  (truncate-string-to-width
   (agent-log--short-project project) width 0 ?\s t))

(defun agent-log--session-live-states (sessions)
  "Return the live-state plist for each session in SESSIONS, nil when not live.
Prefer `agent-log-live-session-info-table-function', which reports every
live session in one snapshot, and fall back to the single-session
`agent-log-live-session-info-function' only when no snapshot function is
installed.  Resolving every session here keeps the snapshot to one call
and lets the caller size the live-tag column before formatting rows."
  (let* ((bulk-live-info-p
          (functionp agent-log-live-session-info-table-function))
         (live-info-table
          (when bulk-live-info-p
            (funcall agent-log-live-session-info-table-function))))
    (mapcar
     (lambda (session)
       (when-let* ((backend (plist-get (cdr session) :backend))
                   (key (cons (agent-log-backend-key backend) (car session))))
         (if bulk-live-info-p
             (gethash key live-info-table)
           (when agent-log-live-session-info-function
             (funcall agent-log-live-session-info-function
                      (car key) (cdr key))))))
     sessions)))

(defun agent-log--max-live-tag-width (live-states)
  "Return the display width of the live-tag column for LIVE-STATES.
The width covers the widest tag plus its trailing separator, and is zero
when no session is live, so archives without live sessions keep the
layout they had before the column existed."
  (let ((max-w 0))
    (dolist (live live-states max-w)
      (when live
        (let ((w (1+ (string-width (agent-log--live-tag-text live)))))
          (when (> w max-w) (setq max-w w)))))))

(defun agent-log--live-tag (live width)
  "Return LIVE's tag padded to WIDTH display columns.
LIVE is nil for a session that is not running, which yields WIDTH spaces
so every row's remaining columns start at the same place."
  (let ((text (if live (agent-log--live-tag-text live) "")))
    (concat (propertize text 'face 'agent-log-live-state)
            (make-string (- width (string-width text)) ?\s))))

(defun agent-log--live-tag-text (live)
  "Return the bracketed state label for LIVE."
  (format "[%s]" (plist-get live :state)))

(defun agent-log--project-column-width (sessions budget)
  "Return the display width of the project column for SESSIONS.
The column is as wide as the longest project name when that fits in
BUDGET, the columns left over once every summary is shown whole.
Otherwise it is as wide as BUDGET allows, but never narrower than the
longest name or `agent-log-project-column-max-width', whichever is
smaller; when that option is nil the column always fits the longest
name."
  (let ((max-w 0))
    (dolist (session sessions)
      (let* ((project (agent-log--short-project
                       (plist-get (cdr session) :project)))
             (w (string-width project)))
        (when (> w max-w) (setq max-w w))))
    (if agent-log-project-column-max-width
        (min max-w (max budget agent-log-project-column-max-width))
      max-w)))

(defun agent-log--max-session-size-width (sessions)
  "Return the maximum display width of session size labels in SESSIONS."
  (let ((max-w 0))
    (dolist (session sessions max-w)
      (let ((w (string-width (agent-log--session-size-label (cdr session)))))
        (when (> w max-w) (setq max-w w))))))

(defun agent-log--session-size-label (metadata)
  "Return a human-readable source file size label for METADATA."
  (if-let* ((state (agent-log--session-file-state metadata))
            (size (car state)))
      (file-size-human-readable size)
    "?"))

(defun agent-log--short-project (path)
  "Extract a short project name from PATH."
  (if (or (null path) (string-empty-p path))
      "unknown"
    (file-name-nondirectory (directory-file-name path))))

(defun agent-log--unique-project-names (paths)
  "Return an alist of (PATH . DISPLAY-NAME) with unique display names for PATHS.
Each display name is the shortest trailing path suffix that no other
path shares at the same depth: the bare leaf name when it is unique,
growing one ancestor directory at a time only as far as needed to
disambiguate collisions.  This guarantees distinct paths never map to
the same display name."
  (let ((comps (mapcar (lambda (p)
                         (cons p (agent-log--path-components p)))
                       paths)))
    (mapcar
     (lambda (entry)
       (cons (car entry)
             (agent-log--minimal-unique-suffix entry comps)))
     comps)))

(defun agent-log--minimal-unique-suffix (entry comps)
  "Return the shortest path suffix of ENTRY unique among COMPS.
ENTRY is a (PATH . COMPONENTS) cons and COMPS is the list of all such
conses.  Falls back to ENTRY's absolute path when it is fully nested
under another path."
  (let* ((path (car entry))
         (components (cdr entry))
         (len (length components)))
    (if (zerop len)
        "unknown"
      (let ((depth 1) result)
        (while (and (<= depth len) (not result))
          (let ((suffix (agent-log--path-suffix components depth)))
            (if (agent-log--suffix-shared-p suffix depth entry comps)
                (setq depth (1+ depth))
              (setq result suffix))))
        (or result (directory-file-name path))))))

(defun agent-log--suffix-shared-p (suffix depth entry comps)
  "Return non-nil if any cons in COMPS other than ENTRY shares SUFFIX.
SUFFIX is the DEPTH-component suffix of ENTRY, and a match counts only
when the other cons yields the same suffix at the same DEPTH."
  (cl-some (lambda (other)
             (and (not (eq other entry))
                  (equal suffix (agent-log--path-suffix (cdr other) depth))))
           comps))

(defun agent-log--path-components (path)
  "Split PATH into its list of non-empty directory components."
  (split-string (directory-file-name (or path "")) "/" t))

(defun agent-log--path-suffix (components depth)
  "Join the last DEPTH elements of COMPONENTS with \"/\"."
  (mapconcat #'identity (last components depth) "/"))

(defun agent-log--format-epoch-ms (ms)
  "Format millisecond epoch timestamp MS as a date-time string."
  (if (numberp ms)
      (format-time-string "%Y-%m-%d %H:%M" (seconds-to-time (/ ms 1000.0)))
    "unknown"))

;;;;; Reading logs

(defun agent-log--read-log (file &optional start)
  "Read the records of log FILE from byte offset START, or all of them.
Return a cons of the records and the offset just past the last line,
where reading can go on.  Each record is a plist with `:log-start' and
`:log-end' added, the offsets where it starts and where the next line
does.  Lines that are not JSON objects are skipped."
  (let* ((records nil)
         (end (agent-transcript-map-lines
               file
               (lambda (line from to)
                 (when-let* ((record (agent-transcript-parse-line line)))
                   (push (append (list :log-start from :log-end to) record)
                         records)))
               :start start)))
    (cons (nreverse records) end)))

(defun agent-log--read-metadata-records (file &optional backend)
  "Return what log FILE says about its session, for BACKEND.
When BACKEND is nil, use `agent-log--default-backend'.  The result is as
`agent-log--metadata-records' returns it."
  (let ((records (car (agent-log--read-log file)))
        (backend (or backend (agent-log--default-backend))))
    (if backend
        (agent-log--metadata-records backend records)
      records)))

;;;;; Entry helpers

(defun agent-log--find-first-message (entries)
  "Return the first user or assistant entry from ENTRIES."
  (seq-find (lambda (e) (member (plist-get e :type) '("user" "assistant")))
            entries))

(defun agent-log--find-progress-entry (entries)
  "Return the first progress entry from ENTRIES."
  (seq-find (lambda (e) (equal (plist-get e :type) "progress"))
            entries))

(defun agent-log--find-session-timestamp (entries)
  "Return the best session timestamp from ENTRIES.
Prefer the first user or assistant timestamp, falling back to the
progress/session metadata timestamp for logs without conversation
turns yet."
  (or (when-let* ((first-msg (agent-log--find-first-message entries)))
        (plist-get first-msg :timestamp))
      (when-let* ((progress (agent-log--find-progress-entry entries)))
        (plist-get progress :timestamp))))

;;;;; Turns

(defun agent-log--turns (records backend)
  "Return the turns of the conversation in RECORDS of a log of BACKEND.
A turn is a plist with `:role', \"user\" or \"assistant\"; `:parts', what
was said and done in it, as `agent-log--parts' returns that;
`:timestamp'; and `:log-start', the offset in the log where it starts."
  (agent-log--join-turns
   backend
   (delq nil (mapcar (lambda (record) (agent-log--turn record backend))
                     records))))

(defun agent-log--turn (record backend)
  "Return the turn that RECORD of BACKEND makes by itself, or nil if none."
  (when-let* ((parts (seq-remove #'agent-log--empty-thinking-p
                                 (agent-log--parts backend record))))
    (list :role (if (seq-some #'agent-log--assistant-part-p parts)
                    "assistant"
                  "user")
          :parts parts
          :timestamp (plist-get record :timestamp)
          :log-start (plist-get record :log-start))))

(defun agent-log--empty-thinking-p (part)
  "Return non-nil if PART is reasoning whose text the log does not have."
  (and (eq (plist-get part :kind) 'thinking)
       (string-blank-p (plist-get part :text))))

(defun agent-log--assistant-part-p (part)
  "Return non-nil if PART comes from the model."
  (memq (plist-get part :kind) '(reply thinking tool-call)))

;;;;; Rendering

(defun agent-log--render-turns (turns backend)
  "Return the Markdown for TURNS of a log of BACKEND."
  (mapconcat (lambda (turn) (agent-log--render-entry turn backend)) turns ""))

(defun agent-log--render-entry (turn backend)
  "Return the Markdown for TURN of a log of BACKEND.
Everything rendered passes through here, and so through the advice that
redacts secrets."
  (let ((parts (plist-get turn :parts)))
    (agent-log--scrub-nul-chars
     (if (equal (plist-get turn :role) "user")
         (agent-log--render-user-turn parts backend)
       (agent-log--render-assistant-turn parts backend)))))

(defun agent-log--scrub-nul-chars (text)
  "Return TEXT with NUL characters replaced by the ␀ symbol.
A single NUL byte in a rendered file makes Emacs visit it as binary,
turning every non-ASCII character into raw bytes."
  (if (string-search "\0" text)
      (string-replace "\0" "␀" text)
    text))

(defun agent-log--render-user-turn (parts backend)
  "Render PARTS of a user turn in a log of BACKEND.
What someone said comes first, under a heading, and then the sections.
Sections with nothing said have no heading, and so follow on from the
turn before."
  (let ((said (seq-filter #'agent-log--user-said-p parts))
        (sections (seq-remove #'agent-log--user-said-p parts)))
    (concat (when said
              (agent-log--render-turn-heading "User" (car said)))
            (mapconcat (lambda (part) (agent-log--render-part part backend))
                       (append said sections)
                       ""))))

(defun agent-log--user-said-p (part)
  "Return non-nil if PART of a user turn is what someone typed or submitted."
  (memq (plist-get part :kind) '(prompt command shell)))

(defun agent-log--render-assistant-turn (parts backend)
  "Render PARTS of an assistant turn in a log of BACKEND.
A reply that comes after a section gets a heading of its own.  Without
one it would belong to that section, and be hidden with it."
  (cl-loop for previous = nil then kind
           for part in parts
           for kind = (plist-get part :kind)
           when (or (null previous)
                    (and (eq kind 'reply) (not (eq previous 'reply))))
           concat (agent-log--render-turn-heading "Assistant" part)
           concat (agent-log--render-part part backend)))

(defun agent-log--render-turn-heading (speaker part)
  "Render the heading for a turn of SPEAKER that starts with PART."
  (format "---\n\n## %s — %s\n\n"
          speaker
          (agent-log--format-iso-timestamp (plist-get part :time))))

(defun agent-log--render-part (part backend)
  "Render PART of a turn in a log of BACKEND."
  (let ((text (plist-get part :text)))
    (pcase (plist-get part :kind)
      ((or 'prompt 'command 'reply) (format "%s\n\n" text))
      ('shell (format "! %s\n\n" text))
      ('thinking (agent-log--render-thinking text))
      ('tool-call (agent-log--render-tool-use part backend))
      ('tool-result
       (agent-log--render-output
        "Tool result"
        (agent-log--extract-tool-result-text (plist-get part :content))))
      ('shell-output (agent-log--render-output "Command output" text))
      ('peer (agent-log--render-peer part))
      ('inserted (agent-log--render-inserted part)))))

(defun agent-log--render-thinking (text)
  "Render TEXT of the model's reasoning."
  (let ((truncated (agent-log--truncate-string
                    text agent-log-max-tool-result-length)))
    (format "#### Thinking\n\n%s\n\n"
            (replace-regexp-in-string "\n\n+" "\n" truncated))))

(defun agent-log--render-tool-use (part backend)
  "Render tool call PART with a summary of its input, as BACKEND makes it."
  (let* ((name (plist-get part :name))
         (summary (agent-log--summarize-tool-input
                   name (plist-get part :input) backend)))
    (format "#### Tool: %s\n\n%s\n\n" name summary)))

(defun agent-log--render-output (heading text)
  "Render TEXT that a program printed as a section with HEADING."
  (agent-log--render-quoted
   heading
   (agent-log--truncate-string text agent-log-max-tool-result-length)))

(defun agent-log--render-peer (part)
  "Render PART, a message from another session or agent, as a section.
The body of one is often encrypted, and then only the heading is left."
  (let ((sender (or (plist-get part :sender) "another session"))
        (task (plist-get part :task))
        (text (plist-get part :text)))
    (agent-log--render-quoted
     (if task
         (format "Task from %s: %s" sender task)
       (format "Message from %s" sender))
     (and (not (string-blank-p text)) text))))

(defun agent-log--render-inserted (part)
  "Render PART, text that the program wrote, as a section named for its source.
Project instructions are cut as output is, since they are a file that is
the same in every session of the project."
  (let* ((source (plist-get part :source))
         (heading (string-join
                   (delq nil (list "Inserted:" source (plist-get part :name)))
                   " "))
         (text (plist-get part :text)))
    (if (equal source "project instructions")
        (agent-log--render-output heading text)
      (agent-log--render-quoted heading text))))

(defun agent-log--render-quoted (heading text)
  "Render a section with HEADING that quotes TEXT, or HEADING alone if nil.
Quoting keeps a heading or a rule in TEXT from ending the section."
  (concat "#### " (agent-log--normalize-whitespace heading) "\n\n"
          (when text
            (concat "> " (string-replace "\n" "\n> " text) "\n\n"))))

(defun agent-log--extract-tool-result-text (content)
  "Extract text from tool result CONTENT, which may be a string or list."
  (cond
   ((stringp content) content)
   ((listp content)
    (mapconcat
     (lambda (item)
       (if (member (plist-get item :type) '("text" "input_text"))
           (plist-get item :text)
         ""))
     content
     "\n"))
   (t "")))

;;;;; Tool input summaries

(defun agent-log--summarize-tool-input (name input &optional backend)
  "Return a concise summary of INPUT for tool NAME.
When BACKEND is non-nil, dispatch to the backend-specific summarizer."
  (let* ((backend (or backend agent-log--backend))
         (summary (if backend
                      (agent-log--summarize-tool-input-by-name backend name input)
                    "")))
    (if (string-empty-p summary)
        (agent-log--summarize-tool-input-generic input)
      summary)))

(defun agent-log--summarize-tool-input-generic (input)
  "Return a generic summary of tool INPUT plist.
Returns an empty string if INPUT is not a proper plist."
  (if (not (and (listp input) (cl-evenp (length input))))
      ""
    (let ((parts '()))
      (cl-loop for (key val) on input by #'cddr
               when (keywordp key)
               do (let* ((k (substring (symbol-name key) 1))
                         (v (agent-log--truncate-string
                             (format "%s" val)
                             agent-log-max-tool-input-length)))
                    (push (format "> **%s**: %s" k v) parts)))
      (string-join (nreverse parts) "\n"))))

;;;;; Timestamps

(defun agent-log--format-iso-timestamp (ts)
  "Format ISO 8601 timestamp TS according to `agent-log-timestamp-format'."
  (if (and (stringp ts) (not (string-empty-p ts)))
      (agent-log--parse-and-format-iso ts)
    "unknown"))

(defun agent-log--parse-and-format-iso (ts)
  "Parse ISO 8601 string TS and format it."
  (condition-case nil
      (let ((time (date-to-time ts)))
        (format-time-string agent-log-timestamp-format time))
    (error ts)))

;;;;; Utilities

(defun agent-log--timestamp> (a b)
  "Return non-nil if timestamp A is more recent than B.
Handles non-numeric values by treating them as 0."
  (> (if (numberp a) a 0)
     (if (numberp b) b 0)))

(defun agent-log--preserve-order-table (collection)
  "Wrap COLLECTION in a completion table that preserves display order.
COLLECTION is a list of strings or an alist of (string . value)."
  (lambda (string pred action)
    (if (eq action 'metadata)
        '(metadata (display-sort-function . identity)
                   (cycle-sort-function . identity))
      (complete-with-action action collection string pred))))

(defun agent-log--normalize-whitespace (str)
  "Collapse all whitespace in STR into single spaces and trim."
  (string-trim (replace-regexp-in-string "[\n\r\t ]+" " " (or str ""))))

(defun agent-log--truncate-string (str max)
  "Truncate STR to MAX characters, appending ellipsis if needed."
  (if (<= (length str) max)
      str
    (concat (substring str 0 max) "…")))

;;;;; Major mode

(defvar agent-log-mode-map
  (let ((map (make-sparse-keymap)))
    (define-key map "n" #'agent-log-next-turn)
    (define-key map "p" #'agent-log-previous-turn)
    (define-key map (kbd "TAB") #'agent-log-toggle-section)
    (define-key map "C" #'agent-log-collapse-all)
    (define-key map "E" #'agent-log-expand-all)
    (define-key map "g" #'agent-log-refresh)
    (define-key map "w" #'agent-log-copy-turn)
    (define-key map "r" #'agent-log-resume-session)
    (define-key map "?" #'agent-log-menu)
    (define-key map "q" #'quit-window)
    map)
  "Keymap for `agent-log-mode'.")

(define-derived-mode agent-log-mode markdown-view-mode "Agent-Log"
  "Major mode for viewing AI coding agent session logs.
\\{agent-log-mode-map}"
  (setq-local outline-regexp "##+ ")
  (setq-local outline-level #'agent-log--outline-level)
  (outline-minor-mode 1)
  ;; Collapsed sections show an ellipsis (the `t' in the cons cell) so
  ;; the user knows there is hidden content they can expand.  Hidden
  ;; sections vanish entirely with no visual indicator.
  (add-to-invisibility-spec '(agent-log-collapsed . t))
  (add-to-invisibility-spec 'agent-log-hidden)
  (add-hook 'kill-buffer-hook #'agent-log--cleanup nil t))

(defun agent-log--outline-level ()
  "Return the outline level based on the number of `#' characters."
  (- (match-end 0) (match-beginning 0) 1))

(defun agent-log--cleanup ()
  "Stop watching the log, and index what the rendered file holds of it."
  (agent-log--stop-watcher)
  (when (and agent-log--session-id agent-log--rendered-file
             agent-log--file-offset)
    (let ((entry (gethash agent-log--session-id (agent-log--read-index)))
          (render (list :file agent-log--rendered-file
                        :jsonl-size agent-log--file-offset
                        :jsonl-turn agent-log--turn-offset)))
      (unless (cl-loop for (key value) on render by #'cddr
                       always (equal value (plist-get entry key)))
        (agent-log--index-update-props agent-log--session-id render)))))

;;;;; Live updates

;; A buffer and its rendered file show the log up to
;; `agent-log--file-offset'.  What the log gets after that can still belong
;; to the last turn, since Codex writes a turn in many records.  So an
;; update renders that turn again, from `agent-log--turn-offset' on, and
;; puts it in place of what was there.  It first checks that the buffer and
;; the file end as the last update left them.  If they do not, because the
;; log was rewritten or the settings changed, the whole log is rendered
;; again, in another process.

(defun agent-log--start-watcher ()
  "Watch the log for changes, and add what it got before the watch began."
  (agent-log--stop-watcher)
  (let ((buffer (current-buffer))
        (watcher (list nil)))
    (setcar watcher
            (file-notify-add-watch
             agent-log--source-file '(change)
             (lambda (event)
               (when (buffer-live-p buffer)
                 (with-current-buffer buffer
                   (agent-log--handle-watch-event watcher (cdr event)))))))
    (setq agent-log--watcher watcher))
  (agent-log--handle-file-change))

(defun agent-log--stop-watcher ()
  "Stop watching the log, if it is being watched."
  (when-let* ((watcher agent-log--watcher))
    (setq agent-log--watcher nil)
    (file-notify-rm-watch (car watcher))))

(defun agent-log--handle-watch-event (watcher event)
  "Act on file notification EVENT about the log, which came from WATCHER.
EVENT is a list of the action and of the files it names.  Ignore it
unless WATCHER is the current one.

Another file can take the log's name, as happens when secrets are
redacted from it.  A watch on the file ends then, and the new file needs
one of its own.  With inotify the watch is on the folder, and goes on."
  (when (eq watcher agent-log--watcher)
    (pcase event
      (`(stopped . ,_)
       (setq agent-log--watcher nil)
       (when (file-exists-p agent-log--source-file)
         (agent-log--forget-render-state)
         (agent-log--start-watcher)))
      ((or `(created . ,_)
           (and `(renamed ,_ ,new)
                (guard (equal (file-name-nondirectory new)
                              (file-name-nondirectory
                               agent-log--source-file)))))
       (agent-log--forget-render-state)
       (agent-log--handle-file-change))
      ;; `stopped' follows these.
      (`(,(or 'deleted 'renamed) . ,_))
      (_ (agent-log--handle-file-change)))))

(defun agent-log--forget-render-state ()
  "Give up what was known about updating, as the log is another file now.
A render that is under way goes on."
  (unless (consp agent-log--render-state)
    (setq agent-log--render-state nil)))

(defun agent-log--handle-file-change ()
  "Add what the log got to the current buffer and its rendered file."
  (when (and agent-log--source-file
             agent-log--file-offset
             (memq agent-log--render-state '(nil done))
             (file-exists-p agent-log--source-file))
    (condition-case err
        (agent-log--catch-up)
      (error
       (message "agent-log: error reading incremental update: %s"
                (error-message-string err))))))

(defun agent-log--catch-up ()
  "Add what the log got, or render it again if that cannot be done.
Render again only once: when an update cannot build on the new render
either, say so and stop, rather than start over at every change."
  (cond ((= agent-log--file-offset
            (file-attribute-size (file-attributes agent-log--source-file))))
        ((null agent-log--turn-offset)
         ;; A record still being written would otherwise cause a render each
         ;; time it grew.
         (unless (agent-log--rendered-whole-p
                  (list :jsonl-size agent-log--file-offset :jsonl-turn nil)
                  agent-log--source-file)
           (agent-log--render-again)))
        ((agent-log--update-last-turn) (setq agent-log--render-state nil))
        ((eq agent-log--render-state 'done)
         (agent-log--stop-updates "its text does not match the log"))
        (t (agent-log--render-again))))

(defun agent-log--update-last-turn ()
  "Render the last turn again, with what the log got after it.
Return nil, having changed nothing, when the log, the buffer or the
rendered file is not as the last update left it."
  (pcase-let* ((backend agent-log--backend)
               (end agent-log--file-offset)
               (`(,records . ,new-end) (agent-log--read-log
                                        agent-log--source-file
                                        agent-log--turn-offset))
               (shown (seq-take-while
                       (lambda (record) (< (plist-get record :log-start) end))
                       records))
               (turns (agent-log--turns records backend)))
    (when (and shown
               (= (plist-get (car shown) :log-start) agent-log--turn-offset)
               ;; The last record may have got its newline only now.
               (<= (plist-get (car (last shown)) :log-end) (1+ end))
               (agent-log--replace-tail
                (agent-log--render-turns
                 (agent-log--turns shown backend) backend)
                (agent-log--render-turns turns backend)))
      (setq agent-log--file-offset new-end
            agent-log--turn-offset (agent-log--last-turn-start turns))
      t)))

(defun agent-log--replace-tail (old new)
  "Put NEW in place of OLD at the end of the rendered file and the buffer.
Write only from the first line where they differ.  Return nil, having
changed nothing, when the file or the buffer does not end in OLD."
  (or (equal old new)
      (save-restriction
        (widen)
        (let ((start (- (point-max) (length old)))
              (kept (agent-log--shared-lines old new)))
          (when (and (>= start (point-min))
                     (equal old (buffer-substring-no-properties
                                 start (point-max)))
                     (agent-log--replace-file-tail old new kept))
            (agent-log--replace-buffer-tail (+ start kept)
                                            (substring new kept))
            t)))))

(defun agent-log--shared-lines (old new)
  "Return the length of the whole lines with which both OLD and NEW start."
  (let ((shared (compare-strings old nil nil new nil nil)))
    (cond ((eq shared t) (length old))
          ((= (1- (abs shared)) (length old)) (length old))
          ((cl-position ?\n old :end (1- (abs shared)) :from-end t)
           (1+ (cl-position ?\n old :end (1- (abs shared)) :from-end t)))
          (t 0))))

(defun agent-log--replace-file-tail (old new kept)
  "Put NEW in place of OLD at the end of the rendered file.
Leave the first KEPT characters, which they share, as they are.  Return
nil, having changed nothing, when the file does not end in OLD."
  (let* ((file agent-log--rendered-file)
         (size (file-attribute-size (file-attributes file)))
         (old-bytes (encode-coding-string old 'utf-8-unix))
         (start (- size (length old-bytes)))
         (from (+ start (length (encode-coding-string (substring old 0 kept)
                                                      'utf-8-unix))))
         (bytes (encode-coding-string (substring new kept) 'utf-8-unix)))
    (when (and (>= start 0)
               ;; Writing cannot make a file shorter.
               (>= (+ from (length bytes)) size)
               (equal old-bytes
                      (with-temp-buffer
                        (set-buffer-multibyte nil)
                        (insert-file-contents-literally file nil start size)
                        (buffer-string))))
      (let ((coding-system-for-write 'no-conversion)
            (create-lockfiles nil))
        ;; The check above is the one that counts, so that Emacs need not
        ;; ask about a file that changed behind its buffer.
        (set-visited-file-modtime)
        (write-region bytes nil file from 'quiet)
        (set-visited-file-modtime))
      t)))

(defun agent-log--replace-buffer-tail (from text)
  "Put TEXT in place of what follows position FROM in the buffer.
Point stays where it was, or at the end if it was there."
  (let ((inhibit-read-only t)
        (at-end (= (point) (point-max))))
    (save-excursion
      (delete-region from (point-max))
      (goto-char from)
      (insert text)
      (agent-log--show-added from))
    (when at-end
      (goto-char (point-max)))
    (set-buffer-modified-p nil)))

(defun agent-log--render-again ()
  "Render the whole log of the current buffer again, in another process."
  (let ((buffer (current-buffer))
        (run (list 'running)))
    (setq agent-log--render-state run)
    (agent-log--render-session-async
     (cons agent-log--session-id (agent-log--buffer-metadata)) nil nil
     (lambda (err)
       (when (buffer-live-p buffer)
         (with-current-buffer buffer
           ;; Not so when this buffer shows the render already.
           (when (eq agent-log--render-state run)
             (agent-log--finish-render-again err))))))))

(defun agent-log--finish-render-again (err)
  "Go on updating after a whole render that did not reach this buffer.
ERR says why, or is nil when the rendered file was up to date already."
  (setq agent-log--render-state nil)
  (pcase (car err)
    ('nil (agent-log--retarget-rendered-buffer
           (agent-log--buffer-metadata)
           (agent-log--render-fields
            (gethash agent-log--session-id (agent-log--read-index)))))
    ;; The newer render will reach this buffer.
    ('agent-log--render-superseded nil)
    ((or 'agent-log--source-changed 'agent-log--index-changed
         'agent-log--summary-changed)
     (agent-log--handle-file-change))
    (_ (agent-log--stop-updates (error-message-string err)))))

(defun agent-log--stop-updates (reason)
  "Stop the live updates of the current buffer, and say so, with REASON."
  (setq agent-log--render-state 'failed)
  (message "agent-log: stopped updating %s: %s; press g to render it again"
           (buffer-name) reason))

(defun agent-log--buffer-metadata ()
  "Return the render metadata of the current buffer's log.
It has the path of the rendered file, so that the file keeps its name."
  (list :file agent-log--source-file
        :project (or agent-log--session-project "")
        :backend agent-log--backend
        :rendered-file agent-log--rendered-file))

;;;;; Navigation commands

(defun agent-log-next-turn ()
  "Move point to the next User or Assistant heading."
  (interactive)
  (let ((pos (agent-log--find-turn-heading t)))
    (if pos
        (goto-char pos)
      (message "No more turns"))))

(defun agent-log-previous-turn ()
  "Move point to the previous User or Assistant heading."
  (interactive)
  (let ((pos (agent-log--find-turn-heading nil)))
    (if pos
        (goto-char pos)
      (message "No previous turns"))))

(defun agent-log--find-turn-heading (forward)
  "Find the next (if FORWARD) or previous turn heading.
Returns the position, or nil."
  (save-excursion
    (if forward (end-of-line) (beginning-of-line))
    (let ((re "^## \\(User\\|Assistant\\) — "))
      (if forward
          (when (re-search-forward re nil t)
            (match-beginning 0))
        (when (re-search-backward re nil t)
          (match-beginning 0))))))

(defun agent-log-toggle-section ()
  "Toggle the visibility of the section at point."
  (interactive)
  (save-excursion
    (beginning-of-line)
    (cond
     ((looking-at "^####+ ")
      (let* ((heading-end (save-excursion (end-of-line) (point)))
             (ov (cl-find-if (lambda (o) (overlay-get o 'agent-log-section))
                             (overlays-at heading-end))))
        (if ov
            (delete-overlay ov)
          (let ((section-end (agent-log--find-section-end)))
            (when (< heading-end section-end)
              (let ((new-ov (make-overlay heading-end section-end nil t)))
                (overlay-put new-ov 'invisible 'agent-log-collapsed)
                (overlay-put new-ov 'agent-log-section t)))))))
     (t
      (when (bound-and-true-p outline-minor-mode)
        (outline-toggle-children))))))

(defun agent-log-collapse-all ()
  "Collapse all tool-use, tool-result, and thinking sections."
  (interactive)
  (agent-log--remove-section-overlays)
  (agent-log--apply-section-visibility "^####+ " 'collapse))

(defun agent-log-expand-all ()
  "Expand all sections."
  (interactive)
  (let ((inhibit-read-only t))
    (if (fboundp 'outline-show-all)
        (outline-show-all)
      (outline-flag-region (point-min) (point-max) nil))
    (agent-log--remove-section-overlays)))

(defconst agent-log--quoted-section-regexp
  (rx bol "#### " (or (seq "Command output" eol) "Inserted: "
                      "Message from " "Task from "))
  "Regexp matching the heading of a section that is always collapsed.")

(defun agent-log--apply-configured-visibility (&optional start end)
  "Apply thinking and tool visibility per user configuration.
When START and END are given, restrict to that region."
  (pcase agent-log-show-thinking
    ('collapsed (agent-log--apply-section-visibility "^#### Thinking$" 'collapse start end))
    ('hidden (agent-log--apply-section-visibility "^#### Thinking$" 'hide start end)))
  (pcase agent-log-show-tools
    ('collapsed (agent-log--apply-section-visibility "^#### Tool" 'collapse start end))
    ('hidden (agent-log--apply-section-visibility "^#### Tool" 'hide start end)))
  (agent-log--apply-section-visibility
   agent-log--quoted-section-regexp 'collapse start end))

(defun agent-log--collapse-as-configured ()
  "Collapse or hide sections per user configuration."
  (agent-log--remove-section-overlays)
  (agent-log--apply-configured-visibility)
  (agent-log--hide-empty-turns))

(defconst agent-log--section-boundary-regexp "^\\(##\\|---$\\)"
  "Regexp matching the start of a line that ends the section before it.")

(defun agent-log--find-section-end ()
  "Find the end of the #### section at point.
Point must be at the beginning of a #### heading line.
The section extends until the next heading (any level) or the
next horizontal rule (`---'), whichever comes first.  Trailing
blank lines before that boundary are included."
  (save-excursion
    (forward-line 1)
    (let ((limit (or (save-excursion
                       (when (re-search-forward
                              agent-log--section-boundary-regexp nil t)
                         (match-beginning 0)))
                     (point-max))))
      (goto-char limit)
      limit)))

(defun agent-log--apply-section-visibility (regexp action &optional start end)
  "Apply visibility ACTION to sections matching REGEXP.
ACTION is `collapse' (hide body, keep heading) or `hide' (hide
heading and body).  When START and END are given, restrict the
search to that region."
  (save-excursion
    (goto-char (or start (point-min)))
    (while (re-search-forward regexp end t)
      (let* ((heading-start (match-beginning 0))
             (heading-end (save-excursion
                            (goto-char heading-start)
                            (end-of-line) (point)))
             (section-end (save-excursion
                            (goto-char heading-start)
                            (agent-log--find-section-end)))
             (ov-start (if (eq action 'collapse) heading-end heading-start))
             (inv-spec (if (eq action 'collapse)
                           'agent-log-collapsed
                         'agent-log-hidden)))
        ;; Do not mark a heading with nothing below it as collapsed.
        (when (string-match-p "[^ \t\n]" (buffer-substring-no-properties
                                         ov-start section-end))
          (let ((ov (make-overlay ov-start section-end nil t)))
            (overlay-put ov 'invisible inv-spec)
            (overlay-put ov 'agent-log-section t)))
        (goto-char section-end)))))

(defun agent-log--show-added (from)
  "Collapse or hide, as configured, what was added from position FROM on."
  (save-excursion
    (goto-char from)
    ;; Text with no heading of its own belongs to the section before it.
    (unless (looking-at-p agent-log--section-boundary-regexp)
      (re-search-backward agent-log--section-boundary-regexp nil 'move))
    (remove-overlays (point) (point-max) 'agent-log-section t)
    (agent-log--apply-configured-visibility (point) (point-max))
    (goto-char from)
    (unless (looking-at-p "---$")
      (re-search-backward "^---$" nil 'move))
    (agent-log--hide-empty-turns (point))))

(defun agent-log--remove-section-overlays ()
  "Remove all section visibility overlays from the current buffer."
  (remove-overlays (point-min) (point-max) 'agent-log-section t))

(defun agent-log--hide-empty-turns (&optional start)
  "Hide turn headings whose visible content is entirely invisible.
After tool/thinking sections are hidden, some assistant turns may
contain no visible content.  This hides those headings and their
preceding separator.  With START, look only at the turns from that
position on, and show again those that now have visible content."
  (save-excursion
    (goto-char (or start (point-min)))
    (remove-overlays (point) (point-max) 'agent-log-empty-turn t)
    (while (re-search-forward "^## Assistant — " nil t)
      (let* ((heading-bol (line-beginning-position))
             ;; Look for "---\n\n" separator just before the heading (5 chars back).
             (turn-start (save-excursion
                           (goto-char heading-bol)
                           (if (re-search-backward
                                "^---$" (max (point-min) (- heading-bol 5)) t)
                               (match-beginning 0)
                             heading-bol)))
             (content-start (save-excursion
                              (end-of-line)
                              (min (1+ (point)) (point-max))))
             (turn-end (save-excursion
                         (goto-char content-start)
                         (if (re-search-forward "^---$" nil t)
                             (match-beginning 0)
                           (point-max)))))
        (when (agent-log--region-all-invisible-p content-start turn-end)
          (let ((ov (make-overlay turn-start turn-end nil t)))
            (overlay-put ov 'invisible 'agent-log-hidden)
            (overlay-put ov 'agent-log-empty-turn t)
            (overlay-put ov 'agent-log-section t)))))))

(defun agent-log--region-all-invisible-p (start end)
  "Return non-nil if all non-whitespace in START..END is invisible."
  (save-excursion
    (goto-char start)
    (catch 'visible
      (while (< (point) end)
        (let ((inv (get-char-property (point) 'invisible)))
          (if (and inv (invisible-p inv))
              (goto-char (next-single-char-property-change
                          (point) 'invisible nil end))
            (if (looking-at-p "[[:space:]\n]")
                (forward-char 1)
              (throw 'visible nil)))))
      t)))

(defun agent-log-refresh ()
  "Re-render from JSONL source and reload buffer."
  (interactive)
  (when agent-log--source-file
    (let ((render (agent-log--render-to-file agent-log--session-id
                                             (agent-log--buffer-metadata))))
      (agent-log--stop-watcher)
      (setq agent-log--render-state nil)
      (agent-log--load-render render)
      (agent-log--maybe-insert-summary agent-log--session-id)
      (goto-char (point-min))
      (set-buffer-modified-p nil)
      (when agent-log-live-update
        (agent-log--start-watcher)))))

(defun agent-log-copy-turn ()
  "Copy the current turn (from ## heading to next ##) to the kill ring."
  (interactive)
  (let ((start (agent-log--turn-start))
        (end (agent-log--turn-end)))
    (when (and start end)
      (kill-ring-save start end)
      (message "Turn copied"))))

(defun agent-log--turn-start ()
  "Return the start position of the current turn heading."
  (save-excursion
    (beginning-of-line)
    (if (looking-at "^## ")
        (point)
      (when (re-search-backward "^## " nil t)
        (point)))))

(defun agent-log--turn-end ()
  "Return the end position of the current turn."
  (save-excursion
    (when-let* ((start (agent-log--turn-start)))
      (goto-char start)
      (forward-line 1)
      (if (re-search-forward "^## " nil t)
          (match-beginning 0)
        (point-max)))))

;;;;; Session summaries

(defconst agent-log--summary-conversation-hash-version 2
  "Version tag for hashes stored in `:summary-conversation-hash'.")

(defconst agent-log--summary-system-message
  "You are a concise summarizer. Given a conversation between a user and an AI \
coding assistant, produce a JSON object with exactly three fields:
- \"oneline\": A single-line summary of around 80 characters capturing the main task \
or topic. Use the imperative mode, as is standard in commit messages.
- \"summary\": A paragraph of 3-5 sentences describing what was discussed, what \
was accomplished, and key outcomes.
- \"name\": A short name for the session: two to five lowercase ASCII words joined \
by hyphens, such as \"parser-unicode-fix\" or \"website-redesign-phase-2\". Someone \
who already knows the work must be able to tell from it which session this is, so \
prefer the specific project, feature, phase or issue over generic words. Use an \
empty string if the conversation does not yet show what the session is about.
Respond with ONLY the JSON object, no markdown formatting, no code fences, \
no other text."
  "System message for summary generation.")

(defun agent-log--find-backend-for-model (model)
  "Return the gptel backend that provides MODEL, or nil."
  (cl-loop for (_name . backend) in gptel--known-backends
           when (member model (gptel-backend-models backend))
           return backend))

(defun agent-log--resolve-summary-backend-and-model ()
  "Return (backend . model) for summary generation.
Resolves `agent-log-summary-backend' and `agent-log-summary-model',
inferring the backend from the model when needed."
  (let* ((model (or agent-log-summary-model gptel-model))
         (backend (cond
                   (agent-log-summary-backend
                    (gptel-get-backend agent-log-summary-backend))
                   (agent-log-summary-model
                    (or (agent-log--find-backend-for-model
                         agent-log-summary-model)
                        gptel-backend))
                   (t gptel-backend))))
    (cons backend model)))

(defun agent-log--conversation-text-from-file (file backend)
  "Extract bounded summary text from JSONL FILE using BACKEND.
Only summary-relevant lines are parsed, and extraction stops once
`agent-log-summary-max-content-length' has been reached."
  (agent-log--conversation-text-from-file-1 file backend t))

(defun agent-log--conversation-text-from-file-full (file backend)
  "Extract all summary-relevant conversation text from JSONL FILE.
Unlike `agent-log--conversation-text-from-file', this does not stop at
`agent-log-summary-max-content-length'.  Use this for freshness
fingerprints so resumed work appended to a long session is detected."
  (agent-log--conversation-text-from-file-1 file backend nil))

(defun agent-log--conversation-text-from-file-1 (file backend bounded)
  "Return what was said in log FILE of BACKEND, or \"\" if nothing was.
A log that has only slash commands in it counts as one where nothing
was.  When BOUNDED is non-nil, stop after collecting enough text for the
summary prompt."
  (let ((backend (or backend (agent-log--default-backend)))
        (texts nil)
        (length 0)
        (conversation nil))
    (agent-transcript-map-lines
     file
     (lambda (line &rest _)
       (when-let* ((turn (agent-log--turn-from-line line backend))
                   (text (agent-log--turn-text turn)))
         (push text texts)
         (cl-incf length (length text))
         (unless (agent-log--only-commands-p turn)
           (setq conversation t))))
     :continue-p (and bounded
                      (lambda ()
                        (< length agent-log-summary-max-content-length))))
    (let ((text (if conversation (string-join (nreverse texts)) "")))
      (if bounded
          (agent-log--limit-summary-text text)
        text))))

(defun agent-log--turn-from-line (line backend)
  "Return the turn in LINE of a log of BACKEND, or nil if it has none.
Parse LINE only if its start says that something may be said in it."
  (when (agent-log--summary-line-candidate-p
         backend (substring line 0 (min (length line) 2048)))
    (when-let* ((record (agent-transcript-parse-line line)))
      (agent-log--turn record backend))))

(defun agent-log--turn-text (turn)
  "Return what was said in TURN, for a summary, or nil if nothing was.
Reasoning, tools and what the program inserted are left out."
  (when-let* ((texts (cl-loop for part in (plist-get turn :parts)
                              for text = (plist-get part :text)
                              when (and (memq (plist-get part :kind)
                                              '(prompt command peer reply))
                                        (not (string-blank-p text)))
                              collect text)))
    (format "%s: %s\n\n"
            (if (equal (plist-get turn :role) "user") "User" "Assistant")
            (string-join texts "\n"))))

(defun agent-log--only-commands-p (turn)
  "Return non-nil if all that was said in TURN is slash commands."
  (cl-loop for part in (plist-get turn :parts)
           never (memq (plist-get part :kind) '(prompt peer reply))))

(defun agent-log--limit-summary-text (text)
  "Limit TEXT to `agent-log-summary-max-content-length'.
When TEXT is too long, keep both the beginning and the end so summaries
can reflect resumed work appended to an older session."
  (let ((max-len agent-log-summary-max-content-length)
        (len (length text)))
    (cond
     ((<= len max-len) text)
     ((< max-len 80) (substring text 0 max-len))
     (t
      (let* ((marker "\n\n[... omitted middle of long session ...]\n\n")
             (available (- max-len (length marker)))
             (head (/ available 2))
             (tail (- available head)))
        (concat (substring text 0 head)
                marker
                (substring text (- len tail))))))))

(defun agent-log--build-summary-prompt (conversation-text)
  "Build a prompt for summarizing CONVERSATION-TEXT."
  (format "Summarize this conversation:\n\n---\n%s\n---" conversation-text))

(defun agent-log--parse-summary-response (response)
  "Parse RESPONSE as a JSON summary object.
Return a plist of `:summary', `:oneline' and `:name', or nil when the
summary or the one-line summary is missing.  `:name' is nil when the
response gives no usable name."
  (condition-case nil
      (let* ((cleaned (string-trim response))
             ;; Remove markdown code fences (``` or ```json) if present
             (cleaned (if (string-match "\\````\\(?:json\\)?[\n\r]+" cleaned)
                          (replace-regexp-in-string
                           "[\n\r]+```\\'" ""
                           (replace-regexp-in-string
                            "\\````\\(?:json\\)?[\n\r]+" "" cleaned))
                        cleaned))
             (parsed (json-parse-string cleaned :object-type 'plist))
             (summary (plist-get parsed :summary))
             (oneline (plist-get parsed :oneline)))
        (when (and (stringp summary) (stringp oneline))
          (list :summary summary
                :oneline oneline
                :name (agent-log--clean-session-name
                       (plist-get parsed :name)))))
    (error nil)))

(defun agent-log--clean-session-name (name)
  "Return NAME as a slug, or nil when it holds no ASCII letter or digit.
NAME is what the model answered, so it may be of any type."
  (when (and (stringp name) (string-match-p "[a-zA-Z0-9]" name))
    (string-trim-right (agent-log--slugify name) "-+")))

(defun agent-log--summary-index-props (parsed)
  "Return the index properties that store PARSED.
PARSED is a plist from `agent-log--parse-summary-response'.  A summary
without a name leaves the name stored before in place."
  (append (list :summary (plist-get parsed :summary)
                :summary-oneline (plist-get parsed :oneline))
          (when-let* ((name (plist-get parsed :name)))
            (list :summary-name name))))

(defun agent-log--sessions-needing-summary (sessions index)
  "Return sessions from SESSIONS needing a summary per INDEX.
Sessions with a live agent process are excluded by session ID."
  (let ((active-ids (cl-loop for backend in (agent-log--active-backend-instances)
                             append (agent-log--active-session-ids
                                     backend sessions))))
    (seq-filter
     (lambda (session)
       (let* ((sid (car session))
              (entry (gethash sid index)))
         (and (not (member sid active-ids))
              (not (agent-log--session-summary-usable-p entry)))))
     sessions)))

(defun agent-log--session-summary-usable-p (entry)
  "Return non-nil if ENTRY has a usable stored summary.
This is intentionally cheaper and looser than
`agent-log--session-summary-current-p': archive-wide summarization and
search should not reread large transcripts merely because metadata-only
rewrites changed JSONL size or mtime."
  (and entry
       (plist-get entry :summary-oneline)
       (agent-log--summary-hash-current-version-p
        (plist-get entry :summary-conversation-hash))))

(defun agent-log--session-summary-current-p (session entry)
  "Return non-nil if SESSION has a current summary in ENTRY."
  (and entry
       (plist-get entry :summary-oneline)
       (agent-log--summary-file-state-current-p session entry)
       (agent-log--summary-hash-current-version-p
        (plist-get entry :summary-conversation-hash))))

(defun agent-log--summary-hash-current-version-p (hash)
  "Return non-nil if HASH uses the current summary hash version."
  (agent-log--summary-hash-version-p
   hash agent-log--summary-conversation-hash-version))

(defun agent-log--summary-hash-version-p (hash version)
  "Return non-nil if HASH uses summary hash VERSION."
  (and (stringp hash)
       (string-prefix-p
        (format "v%d:" version) hash)))

(defun agent-log--summary-file-state-current-p (session entry)
  "Return non-nil if ENTRY was summarized at SESSION's current file state."
  (pcase-let ((`(,size . ,mtime) (agent-log--session-jsonl-state
                                  (cdr session))))
    (and size
         mtime
         (equal size (plist-get entry :summary-jsonl-size))
         (equal mtime (plist-get entry :summary-jsonl-mtime)))))

(defun agent-log--upgrade-summary-index (sessions index)
  "Refresh compatible fingerprinted summary entries in INDEX for SESSIONS.
Return the number of refreshed entries.
This updates current-version summaries whose source file state is
stale and upgrades compatible legacy v1 fingerprints.  Summaries
without a conversation hash are intentionally left stale so they are
refreshed once."
  (let ((refreshed 0))
    (dolist (session sessions)
      (let* ((sid (car session))
             (entry (gethash sid index)))
        (when-let* ((props (agent-log--summary-refresh-props
                            session entry)))
          (agent-log--index-merge index sid props)
          (setq refreshed (1+ refreshed)))))
    (when (> refreshed 0)
      (agent-log--write-index index)
      (message "agent-log: refreshed %d summary index entries" refreshed))
    refreshed))

(defun agent-log--legacy-summary-upgrade-props (session entry)
  "Return current summary freshness props for legacy SESSION ENTRY."
  (when (agent-log--legacy-summary-entry-p entry)
    (agent-log--summary-refresh-props session entry)))

(defun agent-log--summary-refresh-props (session entry)
  "Return freshness props for SESSION ENTRY when its fingerprint matches.
Only entries with a current-version or legacy v1 conversation hash can
be refreshed without another LLM request."
  (when (agent-log--summary-refreshable-entry-p session entry)
    (let* ((metadata (cdr session))
           (state (agent-log--session-jsonl-state metadata))
           (text (agent-log--summary-current-text metadata entry)))
      (when (and state text)
        (agent-log--summary-upgrade-props-for-text entry text state)))))

(defun agent-log--summary-refreshable-entry-p (session entry)
  "Return non-nil if ENTRY may be refreshed for SESSION by fingerprint."
  (and entry
       (plist-get entry :summary-oneline)
       (let ((hash (plist-get entry :summary-conversation-hash)))
         (or (and (agent-log--summary-hash-current-version-p hash)
                  (not (agent-log--summary-file-state-current-p
                        session entry)))
             (agent-log--legacy-summary-entry-p entry)))))

(defun agent-log--summary-current-text (metadata entry)
  "Return the text of the session METADATA describes, if ENTRY has its hash.
Return nil when it has changed since, or cannot be read."
  (condition-case nil
      (let ((text (agent-log--conversation-text-from-file-full
                   (plist-get metadata :file) (plist-get metadata :backend))))
        (and (agent-log--summary-text-current-p entry text)
             text))
    (error nil)))

(defun agent-log--summary-upgrade-props-for-text (entry text state)
  "Return freshness props when ENTRY matches current TEXT and STATE."
  (when (and state (stringp text))
    (let ((current-hash (agent-log--conversation-text-hash text)))
      (cond
       ((equal (plist-get entry :summary-conversation-hash) current-hash)
        (list :summary-conversation-hash current-hash
              :summary-legacy-preserved nil
              :summary-jsonl-size (car state)
              :summary-jsonl-mtime (cdr state)))
       ((agent-log--legacy-summary-text-current-p entry text)
        (list :summary-conversation-hash current-hash
              :summary-legacy-preserved nil
              :summary-jsonl-size (car state)
              :summary-jsonl-mtime (cdr state)))))))

(defun agent-log--legacy-summary-text-current-p (entry text)
  "Return non-nil if TEXT matches legacy summary ENTRY."
  (and (agent-log--summary-hash-version-p
        (plist-get entry :summary-conversation-hash) 1)
       (agent-log--summary-text-current-p entry text)))

(defun agent-log--summary-text-current-p (entry text)
  "Return non-nil if TEXT matches ENTRY's stored conversation hash."
  (and (stringp text)
       (let ((hash (plist-get entry :summary-conversation-hash)))
         (cond
          ((agent-log--summary-hash-current-version-p hash)
           (equal hash (agent-log--conversation-text-hash text)))
          ((agent-log--summary-hash-version-p hash 1)
           (equal hash
                  (agent-log--conversation-text-hash-with-version text 1)))))))

(defun agent-log--legacy-summary-entry-p (entry)
  "Return non-nil if ENTRY has legacy freshness data."
  (and (agent-log--session-stored-real-summary-p entry)
       (agent-log--summary-hash-version-p
        (plist-get entry :summary-conversation-hash) 1)))

(defun agent-log--session-real-summary-current-p (session entry)
  "Return non-nil if SESSION has a current non-sentinel summary in ENTRY."
  (and (agent-log--session-summary-current-p session entry)
       (agent-log--session-stored-real-summary-p entry)))

(defun agent-log--session-real-summary-usable-p (entry)
  "Return non-nil if ENTRY has a usable non-sentinel summary."
  (and (agent-log--session-summary-usable-p entry)
       (agent-log--session-stored-real-summary-p entry)))

(defun agent-log--session-stored-real-summary-p (entry)
  "Return non-nil if ENTRY stores a non-sentinel summary."
  (and entry
       (plist-get entry :summary-oneline)
       (not (equal (plist-get entry :summary-oneline)
                   agent-log--no-conversation-sentinel))))

(defun agent-log--session-legacy-real-summary-p (entry)
  "Return non-nil if ENTRY stores a real summary without a freshness hash."
  (and (agent-log--session-stored-real-summary-p entry)
       (not (agent-log--summary-hash-current-version-p
             (plist-get entry :summary-conversation-hash)))))

(defun agent-log--session-searchable-summary-current-p
    (session entry active-ids)
  "Return non-nil if SESSION has a search-eligible summary in ENTRY.
ACTIVE-IDS is the list of currently running session IDs, which are
excluded from search until their logs settle."
  (and (not (member (car session) active-ids))
       (agent-log--session-real-summary-usable-p entry)))

(defun agent-log--session-conversation-hash (metadata)
  "Return the current conversation hash for session METADATA."
  (let* ((backend (plist-get metadata :backend))
         (jsonl-file (plist-get metadata :file)))
    (agent-log--conversation-text-hash
     (agent-log--conversation-text-from-file-full jsonl-file backend))))

(defun agent-log--session-jsonl-state (metadata)
  "Return (SIZE . MTIME) for the JSONL file in METADATA."
  (when-let* ((file (plist-get metadata :file))
              (attrs (file-attributes file)))
    (cons (file-attribute-size attrs)
          (float-time (file-attribute-modification-time attrs)))))

(defun agent-log--conversation-text-hash (text)
  "Return a versioned SHA-256 hash for conversation TEXT."
  (agent-log--conversation-text-hash-with-version
   text agent-log--summary-conversation-hash-version))

(defun agent-log--conversation-text-hash-with-version (text version)
  "Return a versioned SHA-256 hash for conversation TEXT and VERSION."
  (format "v%d:%s"
          version
          (secure-hash 'sha256 (encode-coding-string text 'utf-8-unix))))

;;;###autoload
(defun agent-log-summarize-sessions ()
  "Generate AI summaries for all sessions lacking a current one.
If summary generation is already in progress, stop it instead."
  (interactive)
  (agent-log--require-summary-method)
  (cond
   (agent-log--summarize-active
    (agent-log-stop-summarize-sessions))
   (t
    (setq agent-log--summarize-blocked-reason nil
          agent-log--summarize-consecutive-failures 0)
    (let* ((sessions (agent-log--read-all-sessions))
           (index (agent-log--read-index)))
      (let ((pending (agent-log--sessions-needing-summary sessions index)))
        (if (null pending)
            (message "All %d sessions already have current summaries"
                     (length sessions))
          (setq agent-log--summarize-active t
                agent-log--summarize-stop nil
                agent-log--summarize-archive-total (length sessions))
          (cl-incf agent-log--summarize-generation)
          (message
           "Generating %d pending summary update(s) out of %d discovered session(s)... (run again to stop)"
           (length pending) agent-log--summarize-archive-total)
          (run-with-timer
           0 nil #'agent-log--summarize-next
           pending 0 (length pending)
           agent-log--summarize-generation)))))))

;;;###autoload
(defun agent-log-recover-rendered-only-summaries (&optional limit)
  "Generate summaries for rendered-only sessions whose JSONL source is gone.
These summaries are explicitly marked in the index as recovered from
rendered Markdown.  With prefix argument LIMIT, recover at most that
many sessions."
  (interactive "P")
  (agent-log--require-summary-method)
  (cond
   (agent-log--rendered-summary-active
    (cl-incf agent-log--rendered-summary-generation)
    (setq agent-log--rendered-summary-active nil
          agent-log--rendered-summary-stop nil
          agent-log--rendered-summary-request-id nil)
    (message "Rendered-only summary recovery stopped"))
   (t
    (let* ((candidates (agent-log--rendered-only-summary-candidates))
           (limit (and limit (prefix-numeric-value limit)))
           (batch (if (and limit (> limit 0))
                      (seq-take candidates limit)
                    candidates)))
      (if (null batch)
          (message "No rendered-only sessions need summary recovery")
        (setq agent-log--rendered-summary-active t
              agent-log--rendered-summary-stop nil)
        (cl-incf agent-log--rendered-summary-generation)
        (message
         "Recovering %d rendered-only summar%s from Markdown..."
         (length batch) (if (= (length batch) 1) "y" "ies"))
        (run-with-timer
         0 nil #'agent-log--summarize-rendered-next
         batch 0 (length batch)
         agent-log--rendered-summary-generation))))))

(defun agent-log--summarize-rendered-next (remaining done total gen)
  "Recover the next rendered-only summary from REMAINING.
DONE, TOTAL, and GEN are chain-continuation state."
  (when (and agent-log--rendered-summary-active
             (= gen agent-log--rendered-summary-generation))
    (if (or (null remaining) agent-log--rendered-summary-stop)
        (let ((stopped agent-log--rendered-summary-stop))
          (setq agent-log--rendered-summary-active nil
                agent-log--rendered-summary-stop nil
                agent-log--rendered-summary-request-id nil)
          (message "Rendered-only summary recovery %s: %d/%d done"
                   (if stopped "stopped" "complete") done total))
      (pcase-let* ((`(,sid . ,entry) (car remaining))
                   (file (plist-get entry :file)))
        (condition-case err
            (let* ((text (agent-log--rendered-conversation-text file))
                   (hash (agent-log--conversation-text-hash text)))
              (if (string-empty-p (string-trim text))
                  (progn
                    (agent-log--index-update-props
                     sid (list :summary agent-log--no-conversation-sentinel
                               :summary-oneline
                               agent-log--no-conversation-sentinel
                               :summary-conversation-hash hash
                               :summary-source :rendered-markdown
                               :summary-rendered-file file
                               :summary-recovered-from-rendered t))
                    (run-with-timer
                     0 nil #'agent-log--summarize-rendered-next
                     (cdr remaining) (1+ done) total gen))
                (agent-log--summarize-rendered-one
                 sid file text remaining done total gen)))
          (error
           (message "Failed to recover summary for %s: %s"
                    sid (error-message-string err))
           (run-with-timer
            0.1 nil #'agent-log--summarize-rendered-next
            (cdr remaining) (1+ done) total gen)))))))

(defun agent-log--summarize-rendered-one
    (sid file text remaining done total gen)
  "Request a summary of rendered Markdown for SID.
FILE is the rendered Markdown source, and TEXT is its conversation text.
REMAINING, DONE, TOTAL, and GEN are chain-continuation state for
`agent-log--summarize-rendered-next'."
  (let ((prompt (agent-log--build-summary-prompt text))
        (request-id (gensym "rendered-summary-")))
    (message "Recovering rendered-only summary %d/%d with %s: %s"
             (1+ done) total (agent-log--summary-method-label)
             (agent-log--truncate-string file 70))
    (setq agent-log--rendered-summary-request-id request-id)
    (agent-log--summary-request
     prompt
     (lambda (response info)
       (when (and (eq agent-log--rendered-summary-request-id request-id)
                  (or (stringp response) (null response)))
         (setq agent-log--rendered-summary-request-id nil)
         (cond
          ((stringp response)
           (agent-log--summarize-rendered-handle-success
            response sid file text remaining done total gen))
          ((plist-get info :unavailable)
           (agent-log--summarize-rendered-stop-unavailable info))
          (t
           (agent-log--summarize-rendered-handle-failure
            sid remaining done total gen))))))))

(defun agent-log--summarize-rendered-stop-unavailable (info)
  "Stop rendered-only summary recovery because no summary tool is usable.
INFO is the failure plist, whose `:error' says why."
  (cl-incf agent-log--rendered-summary-generation)
  (setq agent-log--rendered-summary-active nil
        agent-log--rendered-summary-stop nil)
  (message "Rendered-only summary recovery stopped: %s"
           (plist-get info :error)))

(defun agent-log--summarize-rendered-handle-success
    (response sid file text remaining done total gen)
  "Record rendered-only summary RESPONSE for SID.
FILE is the rendered Markdown source, and TEXT is the summarized input."
  (let ((parsed (agent-log--parse-summary-response response)))
    (when parsed
      (agent-log--index-update-props
       sid (append (agent-log--summary-index-props parsed)
                   (list :summary-conversation-hash
                         (agent-log--conversation-text-hash text)
                         :summary-source :rendered-markdown
                         :summary-rendered-file file
                         :summary-recovered-from-rendered t)))
      (agent-log--update-rendered-summary-file sid)))
  (when (and agent-log--rendered-summary-active
             (= gen agent-log--rendered-summary-generation))
    (run-with-timer
     0.1 nil #'agent-log--summarize-rendered-next
     (cdr remaining) (1+ done) total gen)))

(defun agent-log--summarize-rendered-handle-failure
    (sid remaining done total gen)
  "Advance rendered-only summary recovery after a failed request for SID."
  (message "Rendered-only summary request failed for %s" sid)
  (when (and agent-log--rendered-summary-active
             (= gen agent-log--rendered-summary-generation))
    (run-with-timer
     0.1 nil #'agent-log--summarize-rendered-next
     (cdr remaining) (1+ done) total gen)))

(defun agent-log--auto-session-end-actions (&optional session-id)
  "Run configured automatic actions for SESSION-ID.
When SESSION-ID is nil or cannot be resolved, do nothing.  Automatic
session-end work must not fall back to archive-wide sync or summary
generation, because that can unexpectedly start long foreground work."
  (if-let* ((session (and session-id
                          (agent-log--session-from-id-fast session-id))))
      (if agent-log-auto-sync-sessions
          (agent-log--sync-session
           session
           (lambda ()
             (agent-log--maybe-summarize-session session)))
        (agent-log--maybe-summarize-session session))))

(defun agent-log--auto-all-session-end-actions ()
  "Run archive-wide automatic actions.
This is retained for explicit internal callers; session-end hooks must
not call it as a fallback."
  (if agent-log-auto-sync-sessions
      (agent-log-sync-sessions
       (lambda (result)
         (when (plist-get result :ok)
           (agent-log--maybe-summarize-sessions))))
    (agent-log--maybe-summarize-sessions)))

(defun agent-log--maybe-summarize-sessions ()
  "Run `agent-log-summarize-sessions' if automatic summaries can run."
  (when (agent-log--auto-summarize-ready-p)
    (agent-log-summarize-sessions)))

(defun agent-log--maybe-summarize-session (session)
  "Summarize SESSION in a background process when configured."
  (when (and agent-log-auto-summarize-sessions
             (not agent-log--summarize-blocked-reason))
    (agent-log--summary-method-ready
     (lambda ()
       (agent-log--spawn-summary-worker (car session))))))

(defun agent-log--auto-summary-sweep (&optional session-ids)
  "Start a background worker that summarizes a bounded pending backlog.
When SESSION-IDS is non-nil, the worker prioritizes those sessions."
  (when (agent-log--auto-summarize-ready-p)
    (agent-log--summary-method-ready
     (lambda ()
       (agent-log--spawn-summary-sweep-worker
        agent-log-auto-summarize-sweep-limit
        session-ids)))))

(defun agent-log--maybe-start-auto-summary-sweep (&optional sessions)
  "Start a background summary sweep if automatic backlog work is idle.
When SESSIONS is non-nil, prioritize pending summaries from that
session set instead of spending the sweep limit on the whole archive."
  (when (agent-log--auto-summary-sweep-enabled-p)
    (agent-log--ensure-auto-summary-sweep-timer)
    (when (and (agent-log--auto-summarize-ready-p)
               (not (agent-log--summary-sweep-worker-active-p)))
      (let ((session-ids
             (and sessions
                  (agent-log--pending-summary-session-ids sessions))))
        (when (or (null sessions) session-ids)
          (agent-log--auto-summary-sweep session-ids)
          t)))))

(defun agent-log--pending-summary-session-ids (sessions)
  "Return pending summary session IDs from SESSIONS in display order."
  (let ((index (agent-log--read-index)))
    (mapcar #'car
            (seq-take
             (agent-log--sessions-needing-summary sessions index)
             agent-log-auto-summarize-sweep-limit))))

(defun agent-log--summary-sweep-worker-active-p ()
  "Return non-nil when a background summary sweep worker is active."
  (gethash :sweep agent-log--summary-workers))

(defun agent-log--auto-summarize-ready-p ()
  "Return non-nil when automatic summary generation may start."
  (and agent-log-auto-summarize-sessions
       (not agent-log--summarize-blocked-reason)
       (agent-log--summary-method-loadable-p)
       (not agent-log--summarize-active)))

(defun agent-log--session-needs-summary-p (session)
  "Return non-nil if SESSION lacks a current summary.
Unlike `agent-log--sessions-needing-summary', this predicate does
not exclude live sessions.  It is used by agent lifecycle hooks
that identify the session which just stopped producing output."
  (let* ((sessions (list session))
         (index (agent-log--read-index)))
    (agent-log--upgrade-summary-index sessions index)
    (not (agent-log--session-summary-current-p
          session (gethash (car session) (agent-log--read-index))))))

(defun agent-log--summarize-session (session)
  "Generate an AI summary for SESSION."
  (setq agent-log--summarize-blocked-reason nil
        agent-log--summarize-consecutive-failures 0
        agent-log--summarize-active t
        agent-log--summarize-stop nil
        agent-log--summarize-archive-total 1)
  (cl-incf agent-log--summarize-generation)
  (message "Generating summary for session %s... (run again to stop)"
           (car session))
  (run-with-timer
   0 nil #'agent-log--summarize-next
   (list session) 0 1 agent-log--summarize-generation))

(defun agent-log--spawn-summary-worker (session-id)
  "Start a background summary worker for SESSION-ID.
The worker runs from `temporary-file-directory' because it reads its
state file by absolute path and never uses the working directory, while
`make-process' fails outright when `default-directory' names a directory
that has been deleted or renamed."
  (unless (gethash session-id agent-log--summary-workers)
    (let ((api-key (agent-log--summary-worker-key))
          (state-file (agent-log--summary-worker-state-file session-id)))
      (condition-case err
          (let* ((default-directory temporary-file-directory)
                 (process
                  (make-process
                   :name (format "agent-log-summary-%s" session-id)
                   :buffer nil
                   :noquery t
                   :connection-type 'pipe
                   :command (agent-log--summary-worker-command state-file)
                   :sentinel (lambda (proc event)
                               (agent-log--summary-worker-sentinel
                                session-id proc event)))))
            (agent-log--summary-worker-send-key process api-key)
            (puthash session-id (cons process state-file)
                     agent-log--summary-workers)
            (agent-log--log-quietly
             "agent-log: summarizing session %s in background" session-id))
        (error
         (when (file-exists-p state-file)
           (delete-file state-file))
         (signal (car err) (cdr err)))))))

(defun agent-log--spawn-summary-sweep-worker (limit &optional session-ids)
  "Start a background summary backlog worker for up to LIMIT sessions.
When SESSION-IDS is non-nil, prioritize those sessions.

The worker runs from `temporary-file-directory' because it reads its
state file by absolute path and never uses the working directory, while
`make-process' fails outright when `default-directory' names a directory
that has been deleted or renamed."
  (let ((key :sweep))
    (unless (gethash key agent-log--summary-workers)
      (let ((api-key (agent-log--summary-worker-key))
            (state-file
             (agent-log--summary-sweep-worker-state-file
              limit session-ids)))
        (condition-case err
            (let* ((default-directory temporary-file-directory)
                   (process
                    (make-process
                     :name "agent-log-summary-sweep"
                     :buffer nil
                     :noquery t
                     :connection-type 'pipe
                     :command (agent-log--summary-worker-command state-file)
                     :sentinel (lambda (proc event)
                                 (agent-log--summary-worker-sentinel
                                  key proc event)))))
              (agent-log--summary-worker-send-key process api-key)
              (puthash key (cons process state-file)
                       agent-log--summary-workers)
              (message
               "agent-log: summarizing %s pending sessions in background"
               (if session-ids "selected" "archive")))
          (error
           (when (file-exists-p state-file)
             (delete-file state-file))
           (signal (car err) (cdr err))))))))

(defun agent-log--summary-worker-command (state-file)
  "Return the batch Emacs command loading STATE-FILE."
  (let ((emacs (expand-file-name invocation-name invocation-directory)))
    (list emacs "--quick" "--batch" "--load" state-file)))

(defun agent-log--summary-worker-state-file (session-id)
  "Write and return a private batch state file for SESSION-ID."
  (agent-log--summary-worker-state-file-for-form
   `(agent-log--batch-summarize-session ,session-id)))

(defun agent-log--summary-sweep-worker-state-file (limit &optional session-ids)
  "Write and return a private batch state file for a pending sweep.
When SESSION-IDS is non-nil, write a targeted sweep form."
  (agent-log--summary-worker-state-file-for-form
   `(agent-log--batch-summarize-pending ,limit ',session-ids)))

(defun agent-log--summary-worker-state-file-for-form (form)
  "Write and return a private batch state file that evaluates FORM."
  (let ((file (make-temp-file "agent-log-summary-worker-" nil ".el")))
    (with-temp-file file
      (let ((print-length nil)
            (print-level nil))
        (prin1
         `(unwind-protect
              (progn
                (setq load-path ',load-path
                      exec-path ',exec-path)
                (require 'agent-log)
                (setq agent-log-directory ,agent-log-directory
                      agent-log-backends ',agent-log-backends
                      agent-log-active-backends ',agent-log-active-backends
                      agent-log-auto-rename-sessions
                      ,agent-log-auto-rename-sessions
                      agent-log-summary-method ',agent-log-summary-method
                      agent-log-summary-backend ',agent-log-summary-backend
                      agent-log-summary-model ',agent-log-summary-model
                      agent-log-summary-max-content-length
                      ,agent-log-summary-max-content-length
                      agent-log-summary-claude-program
                      ,agent-log-summary-claude-program
                      agent-log-summary-codex-program
                      ,agent-log-summary-codex-program
                      agent-log-summary-codex-model
                      ',agent-log-summary-codex-model
                      agent-log-summary-cli-timeout
                      ,agent-log-summary-cli-timeout)
                ,@(and (eq agent-log-summary-method 'gptel)
                       (agent-log--summary-worker-gptel-forms))
                ,form)
            (when (and load-file-name (file-exists-p load-file-name))
              (delete-file load-file-name)))
         (current-buffer))
        (terpri (current-buffer))))
    (set-file-modes file #o600)
    file))

(defun agent-log--summary-worker-gptel-forms ()
  "Return the forms that set up gptel in a summary worker.
The forms load gptel, restore its backends and give the summary backend
the API key the worker reads from its standard input."
  `((require 'gptel)
    (setq gptel-model ',(and (boundp 'gptel-model) gptel-model))
    (let* ((key-backend
            ',(agent-log--summary-worker-summary-backend-name))
           (key (agent-log--summary-worker-read-key key-backend)))
      (dolist (spec ',(agent-log--summary-worker-backend-specs))
        (agent-log--summary-worker-restore-backend
         spec key-backend key)))
    (when-let* ((backend-name
                 ',(agent-log--summary-worker-default-backend-name)))
      (setq gptel-backend (gptel-get-backend backend-name)))))

(defun agent-log--summary-worker-summary-backend ()
  "Return the gptel backend used for summaries, or nil.
Return nil when summaries do not go through gptel, so that no API key
is looked up or sent to a worker."
  (when (and (eq agent-log-summary-method 'gptel)
             (boundp 'gptel--known-backends))
    (car (agent-log--resolve-summary-backend-and-model))))

(defun agent-log--summary-worker-summary-backend-name ()
  "Return the name of the gptel backend used for summaries, or nil."
  (when-let* ((backend (agent-log--summary-worker-summary-backend)))
    (gptel-backend-name backend)))

(defun agent-log--summary-worker-send-key (process key)
  "Send API KEY to summary worker PROCESS as one line on its standard input.
The key travels this way rather than in the state file so that it never
reaches the disk.  A nil KEY is sent as an empty line."
  (process-send-string process (concat (or key "") "\n")))

(defun agent-log--summary-worker-key ()
  "Return the API key of the summary backend, or nil.
A function-valued key is called here, in the running Emacs, because the
function may rely on code that the `--quick' worker does not load."
  (when-let* ((backend (agent-log--summary-worker-summary-backend)))
    (let ((gptel-backend backend))
      (gptel--get-api-key))))

(defun agent-log--summary-worker-read-key (backend-name)
  "Return the API key for BACKEND-NAME read from standard input, or nil.
Read nothing when BACKEND-NAME is nil.  An empty line yields nil."
  (when backend-name
    (let ((key (read-from-minibuffer "")))
      (unless (string-empty-p key)
        key))))

(defun agent-log--summary-worker-default-backend-name ()
  "Return the current default gptel backend name, or nil."
  (when (and (boundp 'gptel-backend) gptel-backend)
    (gptel-backend-name gptel-backend)))

(defun agent-log--summary-worker-backend-specs ()
  "Return readable gptel backend specs for the summary worker."
  (when (boundp 'gptel--known-backends)
    (delq nil
          (mapcar (lambda (entry)
                    (agent-log--summary-worker-backend-spec (cdr entry)))
                  gptel--known-backends))))

(defun agent-log--summary-worker-backend-spec (backend)
  "Return a readable constructor spec for gptel BACKEND.
The spec omits the API key, which the worker receives on its standard
input instead; see `agent-log--summary-worker-send-key'."
  (when backend
    (let ((plist
           (list :protocol (gptel-backend-protocol backend)
                 :host (gptel-backend-host backend)
                 :endpoint (gptel-backend-endpoint backend)
                 :header (gptel-backend-header backend)
                 :models (gptel-backend-models backend)
                 :stream (gptel-backend-stream backend)
                 :curl-args (gptel-backend-curl-args backend)
                 :request-params (gptel-backend-request-params backend))))
      (apply #'list (type-of backend) (gptel-backend-name backend)
             (cl-loop for (key value) on plist by #'cddr
                      when (and value (readablep value))
                      collect key and collect value)))))

(defun agent-log--summary-worker-restore-backend (spec &optional key-backend key)
  "Restore a gptel backend from constructor SPEC.
When the backend is named KEY-BACKEND and KEY is non-nil, give it KEY."
  (pcase-let ((`(,type ,name . ,args) spec))
    (agent-log--summary-worker-require-backend type)
    (let ((maker (intern (concat "gptel-make-"
                                 (substring (symbol-name type) 6)))))
      (when (fboundp maker)
        (apply maker name (if (and key (equal name key-backend))
                              (append args (list :key key))
                            args))))))

(defun agent-log--summary-worker-require-backend (type)
  "Require the gptel provider module for backend TYPE."
  (pcase type
    ('gptel-anthropic (require 'gptel-anthropic nil t))
    ('gptel-gemini (require 'gptel-gemini nil t))
    ((or 'gptel-openai 'gptel-openai-responses)
     (require 'gptel-openai nil t))
    ((or 'gptel-deepseek 'gptel-perplexity 'gptel-privategpt)
     (require 'gptel-openai-extras nil t))
    ('gptel-kagi (require 'gptel-kagi nil t))
    ('gptel-ollama (require 'gptel-ollama nil t))
    ('gptel-bedrock (require 'gptel-bedrock nil t))
    ('gptel--gh (require 'gptel-gh nil t))))

(defvar agent-log-summary-worker-finished-hook nil
  "Hook run in the main Emacs when a background summary worker ends.
A worker that failed may have written some summaries before it did, so
the hook runs whatever the worker's exit status.")

(defun agent-log--summary-worker-sentinel (session-id proc event)
  "Log completion of summary worker PROC for SESSION-ID with EVENT.
Then run `agent-log-summary-worker-finished-hook'."
  (when (memq (process-status proc) '(exit signal))
    (let* ((worker (gethash session-id agent-log--summary-workers))
           (state-file (cdr worker))
           (status (process-exit-status proc)))
      (when (eq proc (car worker))
        (remhash session-id agent-log--summary-workers))
      (when (and state-file (file-exists-p state-file))
        (delete-file state-file))
      (unless (zerop status)
        (message "agent-log: background summary failed (exit %d, %s)"
                 status (string-trim event)))
      (run-hooks 'agent-log-summary-worker-finished-hook))))

(defun agent-log--batch-summarize-session (session-id)
  "Summarize SESSION-ID and wait for completion in batch Emacs."
  (agent-log--require-summary-method)
  (let ((agent-log-auto-summarize-sessions t)
        (agent-log--summarize-active nil)
        (agent-log--summarize-blocked-reason nil)
        (agent-log--summarize-failures 0))
    (if-let* ((session (agent-log--find-session-by-id session-id)))
        (progn
          (if (agent-log--session-needs-summary-p session)
              (progn
                (agent-log--summarize-session session)
                (while agent-log--summarize-active
                  (accept-process-output nil 1)))
            (message "agent-log: session %s already has a current summary"
                     session-id))
          (agent-log--batch-summarize-exit))
      (user-error "No session found for %s" session-id))))

(defun agent-log--batch-summarize-pending (limit &optional session-ids)
  "Summarize up to LIMIT pending sessions and wait for completion.
When SESSION-IDS is non-nil, restrict the pending set to those
sessions in the given order."
  (agent-log--require-summary-method)
  (let ((agent-log-auto-summarize-sessions t)
        (agent-log--summarize-active nil)
        (agent-log--summarize-blocked-reason nil)
        (agent-log--summarize-failures 0))
    (let* ((sessions (agent-log--read-all-sessions))
           (target-sessions
            (if session-ids
                (agent-log--sessions-for-ids sessions session-ids)
              sessions))
           (index (agent-log--read-index))
           (pending (agent-log--sessions-needing-summary
                     target-sessions index))
           (limit (max 1 (or limit 1)))
           (batch (seq-take pending limit)))
      (if (null batch)
          (message "agent-log: no pending summaries")
        (setq agent-log--summarize-active t
              agent-log--summarize-stop nil
              agent-log--summarize-archive-total (length sessions))
        (cl-incf agent-log--summarize-generation)
        (message
         "agent-log: summarizing %d/%d pending summary update(s) in background"
         (length batch) (length pending))
        (run-with-timer 0 nil #'agent-log--summarize-next
                        batch 0 (length batch)
                        agent-log--summarize-generation)
        (while agent-log--summarize-active
          (accept-process-output nil 1))
        (agent-log--batch-summarize-exit)))))

(defun agent-log--batch-summarize-exit ()
  "Exit batch Emacs with status 1 if the summary run failed or was blocked."
  (when (or agent-log--summarize-blocked-reason
            (> agent-log--summarize-failures 0))
    (kill-emacs 1)))

(defun agent-log--sessions-for-ids (sessions session-ids)
  "Return SESSIONS matching SESSION-IDS, preserving SESSION-IDS order."
  (let ((by-id (make-hash-table :test #'equal)))
    (dolist (session sessions)
      (puthash (car session) session by-id))
    (delq nil
          (mapcar (lambda (session-id)
                    (gethash session-id by-id))
                  session-ids))))

(defun agent-log--find-session-by-id (session-id)
  "Return the session metadata entry for SESSION-ID, or nil."
  (agent-log--session-from-id-fast session-id))

(defun agent-log--session-from-id-fast (session-id)
  "Return session metadata for SESSION-ID without archive scans."
  (when-let* ((file (agent-log--find-session-file-any session-id)))
    (let ((backend (agent-log--backend-for-file file)))
      (cons session-id
            (plist-put (agent-log--metadata-from-file file backend)
                       :file-dir (file-name-directory file))))))

;;;###autoload
(defun agent-log-stop-summarize-sessions ()
  "Stop summary generation immediately.
Any in-flight gptel request will still complete, but its callback
will not spawn further work."
  (interactive)
  (if agent-log--summarize-active
      (progn
        ;; Bump the generation so that any pending callback or timer
        ;; from the current run becomes stale and is silently ignored.
        (cl-incf agent-log--summarize-generation)
        (setq agent-log--summarize-active nil
              agent-log--summarize-stop nil
              agent-log--summarize-archive-total nil)
        (message "Summary generation stopped"))
    (message "No summary generation in progress")))

(defun agent-log--summarize-next (remaining done total gen)
  "Generate summary for the next session in REMAINING.
DONE sessions processed so far out of TOTAL.  GEN is the
generation counter; if it no longer matches
`agent-log--summarize-generation', this call is stale and does
nothing."
  (when (and agent-log--summarize-active
             (= gen agent-log--summarize-generation))
    (if (or (null remaining) agent-log--summarize-stop)
        (let ((stopped agent-log--summarize-stop))
          (setq agent-log--summarize-active nil
                agent-log--summarize-stop nil
                agent-log--summarize-archive-total nil)
          (message
           "Summary generation %s: %d/%d pending update(s) done"
           (if stopped "stopped" "complete") done total))
      (let* ((session (car remaining))
             (sid (car session))
             (meta (cdr session))
             (jsonl-file (plist-get meta :file)))
        (condition-case err
            (let* ((backend (plist-get meta :backend))
                   (full-text (agent-log--conversation-text-from-file
                               jsonl-file backend))
                   (fingerprint-text
                    (agent-log--conversation-text-from-file-full
                     jsonl-file backend))
                   (text (agent-log--limit-summary-text full-text))
                   (conversation-hash
                    (agent-log--conversation-text-hash fingerprint-text))
                   (jsonl-state (agent-log--session-jsonl-state meta))
                   (index (agent-log--read-index))
                   (entry (gethash sid index))
                   (upgrade-props
                    (agent-log--summary-upgrade-props-for-text
                     entry fingerprint-text jsonl-state)))
              (cond
               (upgrade-props
                (agent-log--index-merge index sid upgrade-props)
                (agent-log--write-index index)
                (message "Preserved existing summary %d/%d" (1+ done) total)
                (run-with-timer 0 nil
                                #'agent-log--summarize-next
                                (cdr remaining) (1+ done) total gen))
               ((string-empty-p (string-trim text))
                (agent-log--index-update-props
                 sid (list :summary agent-log--no-conversation-sentinel
                           :summary-oneline agent-log--no-conversation-sentinel
                           :summary-conversation-hash conversation-hash
                           :summary-jsonl-size (car jsonl-state)
                           :summary-jsonl-mtime (cdr jsonl-state)))
                (run-with-timer 0 nil
                                #'agent-log--summarize-next
                                (cdr remaining) (1+ done) total gen))
               (t
                (agent-log--summarize-one
                 sid meta text conversation-hash jsonl-state
                 remaining done total gen))))
          (error
           (cl-incf agent-log--summarize-failures)
           (message "Failed to summarize %s: %s"
                    sid (error-message-string err))
           ;; Brief delay before the next request to avoid hammering the
           ;; LLM API and to let the event loop process pending I/O.
           (run-with-timer 0.1 nil
                           #'agent-log--summarize-next
                           (cdr remaining)
                           (1+ done) total gen)))))))

(defun agent-log--summarize-one
    (sid meta text conversation-hash jsonl-state remaining done total gen)
  "Request a summary of session SID.
META is the session metadata plist.  TEXT is the extracted
conversation text.  CONVERSATION-HASH fingerprints the full
conversation.  JSONL-STATE is the source file state summarized.
REMAINING, DONE, TOTAL, and GEN are chain-continuation state for
`agent-log--summarize-next'."
  (let ((prompt (agent-log--build-summary-prompt text))
        (request-id (gensym "summarize-"))
        (display (agent-log--summarize-display-name meta text sid)))
    (message
     "Summarizing pending update %d/%d (archive: %d sessions) with %s: %s..."
     (1+ done) total (or agent-log--summarize-archive-total total)
     (agent-log--summary-method-label)
     (agent-log--truncate-string display 70))
    (setq agent-log--summarize-request-id request-id)
    (agent-log--summary-request
     prompt
     (lambda (response info)
       (agent-log--summarize-callback
        response info request-id sid conversation-hash jsonl-state
        remaining done total gen)))))

(defun agent-log--summarize-display-name (meta text sid)
  "Return a human-readable display name from META, TEXT, or SID."
  (let ((display (plist-get meta :display)))
    (if (or (null display)
            (string-empty-p display)
            (string-prefix-p "/" display))
        (if (string-match "\\`User: \\(.+\\)" text)
            (match-string 1 text)
          sid)
      display)))

(defun agent-log--summary-request (prompt callback)
  "Request a summary of PROMPT through `agent-log-summary-method'.
Call CALLBACK with RESPONSE and INFO, as `gptel-request' does: RESPONSE
is the model's reply, or nil on failure, when the plist INFO has an
`:error' saying why.  INFO also has a non-nil `:unavailable' when no
command-line tool that the method allows can be used."
  (if (eq agent-log-summary-method 'gptel)
      (agent-log--summary-request-gptel prompt callback)
    (agent-log--summary-request-cli prompt callback)))

(defun agent-log--summary-request-gptel (prompt callback)
  "Send PROMPT to the gptel summary model and call CALLBACK with the reply.
Tools are disabled so that globally configured ones, such as MCP
servers, are not included in the request."
  (let* ((resolved (agent-log--resolve-summary-backend-and-model))
         (gptel-backend (car resolved))
         (gptel-model (cdr resolved))
         (gptel-use-tools nil))
    (gptel-request prompt
      :system agent-log--summary-system-message
      :callback callback)))

(defun agent-log--summary-request-cli (prompt callback)
  "Summarize PROMPT with the first usable agent command-line tool.
Call CALLBACK as `agent-log--summary-request' describes."
  (agent-log--summary-cli-select
   (lambda (cli program reason)
     (if cli
         (agent-log--summary-cli-run cli program prompt callback)
       (funcall callback nil (list :error reason :unavailable t))))))

(defun agent-log--summary-method-label ()
  "Return a short description of what generates summaries, for messages."
  (pcase agent-log-summary-method
    ('gptel (format "%s" (cdr (agent-log--resolve-summary-backend-and-model))))
    ('agent-cli "Claude Code or Codex")
    ('claude "Claude Code")
    ('codex "Codex")
    (method (format "%s" method))))

(defun agent-log--require-summary-method ()
  "Signal a user error unless `agent-log-summary-method' can be used."
  (unless (agent-log--summary-method-loadable-p)
    (user-error "Package `gptel' is required for summary generation \
unless `agent-log-summary-method' names an agent CLI")))

(defun agent-log--summary-method-loadable-p ()
  "Return non-nil unless summaries need gptel and it cannot be loaded."
  (or (not (eq agent-log-summary-method 'gptel))
      (require 'gptel nil t)))

(defun agent-log--summary-method-ready (callback)
  "Call CALLBACK once `agent-log-summary-method' can generate summaries.
For gptel, call it at once.  For a command-line method, first look,
without waiting, for a tool that is installed and logged in, and call
CALLBACK with `agent-log-summary-method' bound to that tool, so that a
worker started by CALLBACK uses it.  When no tool is usable, suspend
automatic summaries and say why."
  (if (eq agent-log-summary-method 'gptel)
      (funcall callback)
    (agent-log--summary-cli-select
     (lambda (cli _program reason)
       (if cli
           (let ((agent-log-summary-method cli))
             (funcall callback))
         (agent-log--summary-suspend reason))))))

(defun agent-log--summary-suspend (reason)
  "Suspend automatic summaries because of REASON and report it.
Do nothing when automatic summaries are already suspended, so the
reason is reported once."
  (unless agent-log--summarize-blocked-reason
    (setq agent-log--summarize-blocked-reason reason)
    (message "agent-log: automatic summaries suspended: %s; fix this and \
run M-x agent-log-summarize-sessions to retry"
             reason)))

;;;;; Command-line summaries

(defun agent-log--summary-cli-select (callback)
  "Find the first summary tool that is installed and logged in.
Call CALLBACK with CLI, the tool's symbol, PROGRAM, its executable, and
nil.  When no tool that `agent-log-summary-method' allows is usable, call
it with nil, nil and REASON, a string saying why.  Login checks run as
subprocesses, so this returns before CALLBACK is called."
  (agent-log--summary-cli-select-from
   (agent-log--summary-cli-candidates) nil callback))

(defun agent-log--summary-cli-candidates ()
  "Return the tools `agent-log-summary-method' allows, most preferred first."
  (pcase agent-log-summary-method
    ('agent-cli '(claude codex))
    ('claude '(claude))
    ('codex '(codex))))

(defun agent-log--summary-cli-select-from (candidates reasons callback)
  "Call CALLBACK with the first usable tool among CANDIDATES.
REASONS lists, latest first, why earlier candidates were unusable.  See
`agent-log--summary-cli-select' for CALLBACK."
  (if (null candidates)
      (funcall callback nil nil
               (agent-log--summary-cli-unavailable-reason (reverse reasons)))
    (let* ((cli (car candidates))
           (name (agent-log--summary-cli-program-name cli))
           (program (executable-find name))
           (next (lambda (reason)
                   (agent-log--summary-cli-select-from
                    (cdr candidates) (cons reason reasons) callback))))
      (if (null program)
          (funcall next (format "%s is not installed" name))
        (agent-log--summary-cli-start
         (cons program (agent-log--summary-cli-status-args cli))
         nil
         (lambda (result)
           (if (eql (plist-get result :exit) 0)
               (funcall callback cli program nil)
             (funcall next
                      (agent-log--summary-cli-login-reason cli result)))))))))

(defun agent-log--summary-cli-unavailable-reason (reasons)
  "Return why no summary tool can be used, given each tool's REASONS."
  (if reasons
      (format "no agent CLI can generate summaries: %s"
              (string-join reasons "; "))
    (format "`agent-log-summary-method' is %S, which names no agent CLI"
            agent-log-summary-method)))

(defun agent-log--summary-cli-login-reason (cli result)
  "Return why CLI is unusable after its login check ended with RESULT."
  (let ((name (agent-log--summary-cli-program-name cli)))
    (if (plist-get result :exit)
        (format "%s is not logged in (run `%s')"
                name (string-join (cons name (agent-log--summary-cli-login-args
                                              cli))
                                  " "))
      (format "could not check whether %s is logged in: %s"
              name (agent-log--summary-cli-error-detail result)))))

(defun agent-log--summary-cli-program-name (cli)
  "Return the executable name configured for CLI."
  (pcase cli
    ('claude agent-log-summary-claude-program)
    ('codex agent-log-summary-codex-program)))

(defun agent-log--summary-cli-status-args (cli)
  "Return the arguments that make CLI exit with status 0 when logged in."
  (pcase cli
    ('claude '("auth" "status"))
    ('codex '("login" "status"))))

(defun agent-log--summary-cli-login-args (cli)
  "Return the arguments that log in to CLI."
  (pcase cli
    ('claude '("auth" "login"))
    ('codex '("login"))))

(defun agent-log--summary-cli-run (cli program prompt callback)
  "Summarize PROMPT by running CLI's PROGRAM, then call CALLBACK.
CALLBACK receives RESPONSE and INFO as `agent-log--summary-request'
describes."
  (agent-log--summary-cli-start
   (agent-log--summary-cli-command cli program)
   (agent-log--summary-cli-input cli prompt)
   (lambda (result)
     (let ((outcome (agent-log--summary-cli-response cli result)))
       (funcall callback (car outcome) (cdr outcome))))))

(defun agent-log--summary-cli-command (cli program)
  "Return the command that makes CLI's PROGRAM summarize its standard input.
Neither command saves a transcript, so a summary run never becomes a
session itself.  Claude Code runs the Haiku model in safe mode, which
skips hooks, MCP servers and memory files, and with no tools.  Codex runs
with low reasoning effort and read-only access, and ignores the user's
configuration file, whose hooks and notification programs would
otherwise run."
  (pcase cli
    ('claude
     (list program "--print" "--model" "haiku"
           "--no-session-persistence" "--safe-mode" "--tools" ""
           "--output-format" "text"
           "--system-prompt" agent-log--summary-system-message))
    ('codex
     (append (list program "exec" "--ephemeral" "--ignore-user-config"
                   "--skip-git-repo-check" "--sandbox" "read-only"
                   "--color" "never"
                   "--config" "model_reasoning_effort=\"low\"")
             (and agent-log-summary-codex-model
                  (list "--model" agent-log-summary-codex-model))
             (list "-")))))

(defun agent-log--summary-cli-input (cli prompt)
  "Return the standard input that asks CLI to summarize PROMPT.
Claude Code receives the summary instructions as its system prompt.
Codex has no such option, so the instructions precede PROMPT."
  (if (eq cli 'codex)
      (concat agent-log--summary-system-message "\n\n" prompt)
    prompt))

(defun agent-log--summary-cli-response (cli result)
  "Return (RESPONSE . INFO) for a summary run of CLI that ended with RESULT.
RESPONSE is the run's output when it succeeded.  Otherwise it is nil,
and INFO is a plist whose `:error' says why."
  (let ((name (agent-log--summary-cli-program-name cli))
        (output (string-trim (or (plist-get result :stdout) "")))
        (exit (plist-get result :exit)))
    (cond
     ((plist-get result :timed-out)
      (agent-log--summary-cli-failure
       "%s did not finish within %s seconds"
       name agent-log-summary-cli-timeout))
     ((null exit)
      (agent-log--summary-cli-failure
       "%s did not finish: %s"
       name (agent-log--summary-cli-error-detail result)))
     ((/= exit 0)
      (agent-log--summary-cli-failure
       "%s exited with status %d: %s"
       name exit (agent-log--summary-cli-error-detail result)))
     ((string-empty-p output)
      (agent-log--summary-cli-failure "%s returned no output" name))
     (t (cons output nil)))))

(defun agent-log--summary-cli-failure (format-string &rest args)
  "Return a failed (nil . INFO) outcome whose error is FORMAT-STRING with ARGS."
  (cons nil (list :error (apply #'format format-string args))))

(defun agent-log--summary-cli-error-detail (result)
  "Return the last line of standard error in RESULT, or a placeholder."
  (or (car (last (split-string (or (plist-get result :stderr) "")
                               "\n" t "[ \t\r]+")))
      "no error output"))

(defun agent-log--summary-cli-start (command input callback)
  "Run COMMAND without waiting for it, feeding it INPUT on standard input.
When INPUT is nil, close standard input at once.  When the run ends,
call CALLBACK with a plist of `:exit', the exit status, or nil when the
process did not exit by itself; `:stdout' and `:stderr', its output; and
`:timed-out', non-nil when it was stopped after
`agent-log-summary-cli-timeout' seconds.  The run starts in the
directory named by the variable `temporary-file-directory', so no
project's instructions or settings apply to it.  Return the process,
or nil when it could not start, in which case CALLBACK still runs, from
a timer."
  (let ((default-directory temporary-file-directory)
        (stdout (generate-new-buffer " *agent-log-summary-cli*" t))
        (stderr (generate-new-buffer " *agent-log-summary-cli-stderr*" t))
        stderr-pipe
        process)
    (condition-case err
        (progn
          (setq stderr-pipe (make-pipe-process
                             :name "agent-log-summary-cli-stderr"
                             :buffer stderr
                             :coding 'utf-8-unix
                             :noquery t
                             :sentinel #'ignore)
                process (make-process
                         :name "agent-log-summary-cli"
                         :buffer stdout
                         :stderr stderr-pipe
                         :command command
                         :connection-type 'pipe
                         :coding 'utf-8-unix
                         :noquery t
                         :sentinel #'agent-log--summary-cli-sentinel))
          (process-put process 'agent-log-callback callback)
          (process-put process 'agent-log-stderr stderr-pipe)
          (process-put process 'agent-log-timer
                       (run-at-time agent-log-summary-cli-timeout nil
                                    #'agent-log--summary-cli-stop process))
          (agent-log--summary-cli-send process input)
          process)
      (error
       (if (processp process)
           (progn
             (process-put process 'agent-log-callback nil)
             (agent-log--summary-cli-cleanup process)
             (delete-process process))
         (when (processp stderr-pipe)
           (delete-process stderr-pipe))
         (kill-buffer stdout)
         (kill-buffer stderr))
       (run-at-time 0 nil callback
                    (list :exit nil :stdout ""
                          :stderr (format "%s: %s" (car command)
                                          (error-message-string err))))
       nil))))

(defun agent-log--summary-cli-send (process input)
  "Send INPUT, unless nil, to summary PROCESS and close its standard input.
A process may end before it has read its input, for instance because the
user is not logged in.  Sending then fails, and that error is ignored:
the sentinel reports how the process ended, which says why."
  (ignore-errors
    (when input
      (process-send-string process input))
    (process-send-eof process)))

(defun agent-log--summary-cli-sentinel (process _event)
  "Pass the result of summary PROCESS to its callback once it has ended."
  (when-let* (((memq (process-status process) '(exit signal)))
              (callback (process-get process 'agent-log-callback)))
    (process-put process 'agent-log-callback nil)
    (let ((result (agent-log--summary-cli-result process)))
      (agent-log--summary-cli-cleanup process)
      (funcall callback result))))

(defun agent-log--summary-cli-result (process)
  "Return the result plist of ended summary PROCESS.
Read what is left on its standard error pipe first, without waiting."
  (let ((stderr-pipe (process-get process 'agent-log-stderr)))
    (while (and (process-live-p stderr-pipe)
                (accept-process-output stderr-pipe 0 nil t)))
    (list :exit (and (eq (process-status process) 'exit)
                     (process-exit-status process))
          :stdout (agent-log--summary-cli-buffer-text (process-buffer process))
          :stderr (agent-log--summary-cli-buffer-text
                   (process-buffer stderr-pipe))
          :timed-out (process-get process 'agent-log-timed-out))))

(defun agent-log--summary-cli-buffer-text (buffer)
  "Return the text of BUFFER, or the empty string when it is gone."
  (if (buffer-live-p buffer)
      (with-current-buffer buffer
        (buffer-string))
    ""))

(defun agent-log--summary-cli-cleanup (process)
  "Release the timer, standard error pipe and buffers of summary PROCESS."
  (when-let* ((timer (process-get process 'agent-log-timer)))
    (cancel-timer timer))
  (when-let* ((stderr-pipe (process-get process 'agent-log-stderr)))
    (let ((buffer (process-buffer stderr-pipe)))
      (delete-process stderr-pipe)
      (when (buffer-live-p buffer)
        (kill-buffer buffer))))
  (let ((buffer (process-buffer process)))
    (when (buffer-live-p buffer)
      (kill-buffer buffer))))

(defun agent-log--summary-cli-stop (process)
  "Kill summary PROCESS, which outlived `agent-log-summary-cli-timeout'."
  (when (process-live-p process)
    (process-put process 'agent-log-timed-out t)
    (kill-process process)))

(defun agent-log--summarize-callback
    (response info request-id sid conversation-hash jsonl-state
              remaining done total gen)
  "Handle the gptel RESPONSE for a summary request.
INFO is the gptel callback info plist.  REQUEST-ID identifies the
in-flight request.  SID is the session ID.  CONVERSATION-HASH
fingerprints the summarized content.  JSONL-STATE is the source file
state summarized.  REMAINING, DONE, TOTAL, and GEN are
chain-continuation state.  Non-string responses are ignored; only the
final string response or an error consumes the request guard and
advances the chain."
  (when (eq agent-log--summarize-request-id request-id)
    (cond
     ((stringp response)
      (agent-log--summarize-handle-success
       response sid conversation-hash jsonl-state remaining done total gen))
     ((null response)
      (agent-log--summarize-handle-failure
       info sid remaining done total gen)))))

(defun agent-log--summarize-handle-success
    (response sid conversation-hash jsonl-state remaining done total gen)
  "Record the successful summary RESPONSE for session SID.
RESPONSE is the LLM's reply.  CONVERSATION-HASH fingerprints the full
conversation.  JSONL-STATE is the source file state summarized.
REMAINING, DONE, TOTAL, and GEN are chain-continuation state passed to
`agent-log--summarize-next' for the next session."
  (setq agent-log--summarize-request-id nil
        agent-log--summarize-consecutive-failures 0)
  (when (and agent-log--summarize-active
             (= gen agent-log--summarize-generation))
    (let ((parsed (agent-log--parse-summary-response response)))
      (if parsed
          (let* ((previous-entry (gethash sid (agent-log--read-index)))
                 (previous-oneline
                  (plist-get previous-entry :summary-oneline)))
            (agent-log--index-update-props
             sid (append (agent-log--summary-index-props parsed)
                         (list :summary-conversation-hash conversation-hash
                               :summary-jsonl-size (car jsonl-state)
                               :summary-jsonl-mtime (cdr jsonl-state))))
            (agent-log--update-rendered-summary-file sid)
            (when agent-log-auto-rename-sessions
              (when (require 'agent-log-claude nil t)
                (agent-log-claude--maybe-rename-session
                 sid (plist-get parsed :oneline) previous-oneline))))
        (cl-incf agent-log--summarize-failures)
        (message "Failed to parse summary for %s" sid)))
    (run-with-timer
     0.1 nil
     #'agent-log--summarize-next
     (cdr remaining)
     (1+ done) total gen)))

(defun agent-log--summarize-handle-failure (info sid remaining done total gen)
  "Handle an API failure for session SID.
INFO is the gptel callback info plist with `:status' and `:error'
fields.  REMAINING, DONE, TOTAL, and GEN are chain-continuation
state.  Aborts the run on auth errors (and blocks auto-restart) or
after `agent-log--summarize-max-consecutive-failures' consecutive
failures; otherwise logs the error and advances to the next session.
A missing or logged-out summary command-line tool blocks like an auth
error."
  (setq agent-log--summarize-request-id nil)
  (cl-incf agent-log--summarize-consecutive-failures)
  (cl-incf agent-log--summarize-failures)
  (let* ((err-msg (agent-log--summarize-error-message info))
         (err-class (agent-log--summarize-classify-error info))
         (auth-error (memq err-class '(auth unavailable)))
         (too-many (>= agent-log--summarize-consecutive-failures
                       agent-log--summarize-max-consecutive-failures)))
    (cond
     (auth-error
      (agent-log--summarize-abort sid err-msg t (1+ done) total))
     (too-many
      (agent-log--summarize-abort sid err-msg nil (1+ done) total))
     (t
      (message "Summary request failed for %s: %s" sid err-msg)
      (when (and agent-log--summarize-active
                 (= gen agent-log--summarize-generation))
        (run-with-timer
         0.1 nil
         #'agent-log--summarize-next
         (cdr remaining)
         (1+ done) total gen))))))

(defun agent-log--summarize-abort (sid err-msg blocking-p done total)
  "Abort the in-progress summary run after a fatal error.
SID is the failing session ID.  ERR-MSG is a human-readable error
description.  When BLOCKING-P is non-nil, set
`agent-log--summarize-blocked-reason' so auto-summarize hooks skip
until cleared by an interactive call to `agent-log-summarize-sessions'.
DONE and TOTAL are progress counters used in the abort message."
  (cl-incf agent-log--summarize-generation)
  (setq agent-log--summarize-active nil
        agent-log--summarize-stop nil
        agent-log--summarize-archive-total nil
        agent-log--summarize-consecutive-failures 0)
  (when blocking-p
    (setq agent-log--summarize-blocked-reason err-msg))
  (message
   "Summary aborted at pending update %d/%d (%s): %s%s"
   done total sid err-msg
   (if blocking-p
       " — auto-summarize suspended; fix the issue and run M-x agent-log-summarize-sessions to retry"
     "")))

(defun agent-log--summarize-classify-error (info)
  "Classify the error described by gptel callback INFO plist.
Returns one of: `unavailable' when no summary command-line tool can
be used, `auth' for HTTP 400/401/403 (won't resolve without user
action), `rate-limit' for 429, `server' for 5xx, `client' for other
4xx, or nil when no HTTP status is available."
  (let* ((status (plist-get info :status))
         (code (when (stringp status)
                 (string-to-number status))))
    (cond
     ((plist-get info :unavailable) 'unavailable)
     ((or (null code) (zerop code)) nil)
     ((memq code '(400 401 403)) 'auth)
     ((= code 429) 'rate-limit)
     ((and (>= code 400) (< code 500)) 'client)
     ((>= code 500) 'server)
     (t nil))))

(defun agent-log--summarize-error-message (info)
  "Return a human-readable error string from gptel callback INFO plist.
Combines the `:status' and `:error' fields when present, falling back
to \"unknown error\" if neither is informative."
  (let* ((status (plist-get info :status))
         (error-data (plist-get info :error))
         (msg (agent-log--summarize-error-data-message error-data)))
    (cond
     ((and status msg) (format "(%s) %s" status (string-trim msg)))
     (msg (string-trim msg))
     (status (format "HTTP %s" status))
     (t "unknown error"))))

(defun agent-log--summarize-error-data-message (error-data)
  "Extract a message string from gptel ERROR-DATA.
ERROR-DATA may be a string, a plist with `:message', an alist with
a `message' entry, or nil.  Returns a string or nil."
  (let ((raw (cond
              ((stringp error-data) error-data)
              ((and (listp error-data)
                    (keywordp (car-safe error-data)))
               (plist-get error-data :message))
              ((and (listp error-data)
                    (consp (car-safe error-data)))
               (cdr (assq 'message error-data))))))
    (cond
     ((stringp raw) raw)
     ((null raw) nil)
     (t (format "%s" raw)))))

(defun agent-log--maybe-insert-summary (session-id)
  "Insert the AI summary for SESSION-ID into the current buffer, if available.
Rendered files now embed the summary block, so skip insertion when one
is already present after the header to avoid duplicating it."
  (let* ((index (agent-log--read-index))
         (entry (gethash session-id index))
         (summary (when entry (plist-get entry :summary))))
    (when summary
      (let ((inhibit-read-only t))
        (save-excursion
          (agent-log--remove-inserted-summary)
          (goto-char (point-min))
          (when (and (re-search-forward "^# Session:.*\n\n" nil t)
                     (not (looking-at "> \\*\\*Summary\\*\\*:")))
            (let ((start (point)))
              (insert (format "> **Summary**: %s\n\n" summary))
              (put-text-property start (point)
                                 'agent-log-summary t))))))))

(defun agent-log--update-rendered-summary-file (session-id &optional index)
  "Insert or replace SESSION-ID's summary in its rendered file.
When INDEX is non-nil, use it instead of reading the rendered index
from disk."
  (let* ((index (or index (agent-log--read-index)))
         (entry (gethash session-id index))
         (file (plist-get entry :file))
         (summary-text (agent-log--rendered-summary-text session-id index)))
    (when (and file summary-text (file-exists-p file))
      (with-temp-buffer
        (insert-file-contents file)
        (goto-char (point-min))
        (when (re-search-forward "^# Session:.*\n\n" nil t)
          (when (looking-at "> \\*\\*Summary\\*\\*: \\(?:.\\|\n> \\)*\n\n")
            (delete-region (match-beginning 0) (match-end 0)))
          (insert summary-text)
          (write-region (point-min) (point-max) file nil 'quiet))))))

(defun agent-log--remove-inserted-summary ()
  "Remove any previously inserted summary from the current buffer."
  (let ((inhibit-read-only t))
    (save-excursion
      (goto-char (point-min))
      (let ((start (text-property-any
                    (point-min) (point-max) 'agent-log-summary t)))
        (when start
          (let ((end (next-single-property-change
                      start 'agent-log-summary nil (point-max))))
            (delete-region start end)))))))

;;;;; AI search

(defconst agent-log--search-scope-system-message
  "You are a search-scope assistant for a conversation log archive.  Given a \
user's natural language query plus metadata about the archive (available \
projects with session counts, and the date range), return a JSON object that \
narrows which sessions to search.

Return ONLY a JSON object with these fields:
- \"projects\": an array of project short-names to include, or the string \
\"all\" to include every project.
- \"date_after\": an ISO 8601 date string (YYYY-MM-DD) for the earliest date \
to include, or null for no lower bound.
- \"date_before\": an ISO 8601 date string (YYYY-MM-DD) for the latest date \
to include, or null for no upper bound.

Be inclusive rather than exclusive.  If the query does not mention a specific \
project or date range, use \"all\" and null dates.  Only narrow when the query \
clearly indicates a scope.

Respond with ONLY the JSON object, no markdown formatting, no code fences."
  "System message for search scope narrowing (stage 1).")

(defconst agent-log--search-system-message
  "You are a search assistant for a conversation log archive.  You receive a \
user's query and a set of session summaries.  Each summary has a SESSION_ID, \
a one-line summary, and a paragraph summary.

Your task: identify the sessions most relevant to the query and produce a \
markdown narrative describing what you found.  Use markdown links of the form \
[description](SESSION_ID) to reference sessions.  The SESSION_ID is a UUID; \
use it verbatim as the link target.

Guidelines:
- Lead with the most relevant sessions.
- Explain WHY each session is relevant to the query.
- Group related sessions when appropriate.
- If no sessions are relevant, say so clearly.
- Be concise but informative.
- Do not fabricate session content; only reference what the summaries describe.
- The prompt includes a \"Search scope\" section describing how the archive \
was filtered before reaching you.  If the scope is narrower than \"all \
projects, all dates\", mention this at the end of your response so the user \
knows some sessions may have been excluded."
  "System message for search selection (stage 2).")

(defun agent-log--resolve-search-scope-backend-and-model ()
  "Return (backend . model) for search scope narrowing (stage 1).
Resolves `agent-log-search-scope-backend' and
`agent-log-search-scope-model', inferring the backend from the
model when needed."
  (let* ((model (or agent-log-search-scope-model gptel-model))
         (backend (cond
                   (agent-log-search-scope-backend
                    (gptel-get-backend agent-log-search-scope-backend))
                   (agent-log-search-scope-model
                    (or (agent-log--find-backend-for-model
                         agent-log-search-scope-model)
                        gptel-backend))
                   (t gptel-backend))))
    (cons backend model)))

(defun agent-log--resolve-search-backend-and-model ()
  "Return (backend . model) for search selection (stage 2).
Resolves `agent-log-search-backend' and `agent-log-search-model',
inferring the backend from the model when needed."
  (let* ((model (or agent-log-search-model gptel-model))
         (backend (cond
                   (agent-log-search-backend
                    (gptel-get-backend agent-log-search-backend))
                   (agent-log-search-model
                    (or (agent-log--find-backend-for-model
                         agent-log-search-model)
                        gptel-backend))
                   (t gptel-backend))))
    (cons backend model)))

(defun agent-log--search-gather-metadata (sessions index)
  "Compute metadata for SESSIONS and INDEX needed by the search pipeline.
Returns a plist with:
  :projects     - alist of (SHORT-NAME . COUNT) for searchable summaries
  :date-earliest - earliest timestamp (epoch-ms) among searchable sessions
  :date-latest   - latest timestamp (epoch-ms) among searchable sessions
  :summarized    - count of sessions with searchable usable summaries
  :unsummarized  - count of sessions without usable summaries
  :legacy-summaries - count of real summaries lacking freshness hashes
  :empty-summaries  - count of usable summaries for empty sessions"
  (let ((project-counts (make-hash-table :test #'equal))
        (active-ids (cl-loop for backend in (agent-log--active-backend-instances)
                             append (agent-log--active-session-ids backend)))
        (earliest nil)
        (latest nil)
        (summarized 0)
        (unsummarized 0)
        (legacy-summaries 0)
        (empty-summaries 0))
    (dolist (session sessions)
      (let* ((sid (car session))
             (meta (cdr session))
             (entry (gethash sid index))
             (ts (plist-get meta :timestamp))
             (project (agent-log--short-project (plist-get meta :project)))
             (active (member sid active-ids))
             (current-summary
              (and (not active)
                   (agent-log--session-summary-usable-p entry)))
             (real-summary (agent-log--session-stored-real-summary-p entry))
             (legacy-summary (agent-log--session-legacy-real-summary-p entry)))
        (let ((oneline (and entry (plist-get entry :summary-oneline))))
          (cond
           ;; Has a real summary: count it and track its metadata.
           ((and current-summary
                 real-summary)
            (cl-incf summarized)
            (cl-incf (gethash project project-counts 0))
            (when (or (null earliest) (and (numberp ts) (< ts earliest)))
              (setq earliest ts))
            (when (or (null latest) (and (numberp ts) (> ts latest)))
              (setq latest ts)))
           ;; Empty session (sentinel) or active session: silently skip.
           ((or active
                (and current-summary
                     (equal oneline agent-log--no-conversation-sentinel)))
            (when (and current-summary
                       (equal oneline agent-log--no-conversation-sentinel))
              (cl-incf empty-summaries)))
           ;; Legacy summaries must be refreshed before search can trust them.
           (legacy-summary
            (cl-incf legacy-summaries)
            (cl-incf unsummarized))
           ;; No current summary: genuinely unsummarized.
           (t (cl-incf unsummarized))))))
    (let (projects)
      (maphash (lambda (name count) (push (cons name count) projects))
               project-counts)
      (setq projects (sort projects (lambda (a b) (> (cdr a) (cdr b)))))
      (list :projects projects
            :date-earliest earliest
            :date-latest latest
            :summarized summarized
            :unsummarized unsummarized
            :legacy-summaries legacy-summaries
            :empty-summaries empty-summaries))))

(defun agent-log--search-build-scope-prompt (query metadata)
  "Build the stage 1 scope-narrowing prompt from QUERY and METADATA."
  (let* ((projects (plist-get metadata :projects))
         (earliest (plist-get metadata :date-earliest))
         (latest (plist-get metadata :date-latest))
         (summarized (plist-get metadata :summarized))
         (project-lines
          (mapconcat (lambda (p) (format "  - %s (%d sessions)" (car p) (cdr p)))
                     projects "\n"))
         (date-from (if earliest
                        (format-time-string "%Y-%m-%d" (/ earliest 1000))
                      "unknown"))
         (date-to (if latest
                      (format-time-string "%Y-%m-%d" (/ latest 1000))
                    "unknown")))
    (format "User query: %S\n\nArchive metadata:\n- Projects:\n%s\n- Date range: %s to %s\n- Total sessions with current summaries: %d"
            query project-lines date-from date-to summarized)))

(defun agent-log--search-parse-scope-response (response)
  "Parse RESPONSE as a JSON scope object.
Returns a plist (:projects LIST-OR-ALL :date-after EPOCH-OR-NIL
:date-before EPOCH-OR-NIL), or nil on parse failure."
  (when (stringp response)
    (let ((text (string-trim response)))
      ;; Strip markdown code fences if present.
      (when (string-match "\\````\\(?:json\\)?\n?" text)
        (setq text (substring text (match-end 0))))
      (when (string-match "\n?```\\'" text)
        (setq text (substring text 0 (match-beginning 0))))
      (condition-case nil
          (let* ((json-object-type 'plist)
                 (json-array-type 'list)
                 (obj (json-read-from-string text))
                 (projects (plist-get obj :projects))
                 (date-after (plist-get obj :date_after))
                 (date-before (plist-get obj :date_before)))
            (list :projects (if (and (stringp projects)
                                     (equal projects "all"))
                                "all"
                              (if (listp projects) projects "all"))
                  :date-after (agent-log--search-parse-date date-after)
                  :date-before (agent-log--search-parse-date date-before)))
        (error nil)))))

(defun agent-log--search-parse-date (date-string)
  "Parse DATE-STRING (YYYY-MM-DD) to epoch milliseconds, or nil."
  (when (and (stringp date-string)
             (string-match "\\`\\([0-9]\\{4\\}\\)-\\([0-9]\\{2\\}\\)-\\([0-9]\\{2\\}\\)\\'" date-string))
    (let ((time (encode-time 0 0 0
                             (string-to-number (match-string 3 date-string))
                             (string-to-number (match-string 2 date-string))
                             (string-to-number (match-string 1 date-string)))))
      (* (float-time time) 1000))))

(defun agent-log--search-apply-scope (sessions index scope)
  "Filter SESSIONS using INDEX and SCOPE criteria.
Returns sessions that match the project filter, fall within the
date range, and have a searchable current summary in the INDEX."
  (let ((projects (plist-get scope :projects))
        (date-after (plist-get scope :date-after))
        (date-before (plist-get scope :date-before))
        (active-ids (cl-loop for backend in (agent-log--active-backend-instances)
                             append (agent-log--active-session-ids backend))))
    (seq-filter
     (lambda (session)
       (let* ((sid (car session))
              (meta (cdr session))
              (entry (gethash sid index))
              (ts (plist-get meta :timestamp))
              (project (agent-log--short-project (plist-get meta :project))))
         (and
          ;; Must have a summary.
          (agent-log--session-searchable-summary-current-p
           session entry active-ids)
          ;; Project filter.
          (or (equal projects "all")
              (member project projects))
          ;; Date range.
          (or (null date-after)
              (and (numberp ts) (>= ts date-after)))
          (or (null date-before)
              ;; Add 86400000 ms (one day) to make the upper bound
              ;; inclusive of the entire day.
              (and (numberp ts) (<= ts (+ date-before 86400000)))))))
     sessions)))

(defun agent-log--search-estimate-tokens (text)
  "Return a rough token estimate for TEXT (one token per four characters)."
  (if (and text (stringp text) (> (length text) 0))
      (/ (length text) 4)
    0))

(defun agent-log--search-check-budget (prompt-text system-text model)
  "Check if the estimated cost of PROMPT-TEXT and SYSTEM-TEXT exceeds the budget.
MODEL is the gptel model symbol for pricing lookup.
Returns non-nil if the user approves or the budget is not exceeded."
  (let* ((estimated-tokens (+ (agent-log--search-estimate-tokens prompt-text)
                              (agent-log--search-estimate-tokens system-text)))
         (budget-type (car agent-log-search-budget))
         (budget-limit (cdr agent-log-search-budget)))
    (pcase budget-type
      ('tokens
       (if (> estimated-tokens budget-limit)
           (y-or-n-p
            (format "Estimated ~%d tokens (budget: %d). Continue? "
                    estimated-tokens budget-limit))
         t))
      ('dollars
       (if (and (require 'gptel-plus nil t)
                (fboundp 'gptel-plus-compute-cost))
           (let ((input-rate (get model :input-cost)))
             (if input-rate
                 (let ((estimated-cost (/ (* estimated-tokens input-rate) 1000000.0)))
                   (if (> estimated-cost budget-limit)
                       (y-or-n-p
                        (format "Estimated ~$%.4f (budget: $%.2f). Continue? "
                                estimated-cost budget-limit))
                     t))
               ;; No pricing data for this model; proceed.
               (message "agent-log: no pricing data for %s; budget not enforced" model)
               t))
         ;; gptel-plus not available; proceed with warning.
         (message "agent-log: dollar budget requires gptel-plus; budget not enforced")
         t))
      (_ t))))

(defun agent-log--search-build-selection-prompt
    (query filtered-sessions index scope total matched)
  "Build the stage 2 selection prompt.
QUERY is the user's search string.  FILTERED-SESSIONS and INDEX
provide the session data.  SCOPE is the stage 1 narrowing plist.
TOTAL is the number of summarized sessions before filtering.
MATCHED is the number that passed the scope filter."
  (let ((session-blocks (agent-log--search-format-session-blocks
                         filtered-sessions index))
        (scope-text (agent-log--search-format-scope
                     scope total matched
                     (length filtered-sessions))))
    (format "User query: %S\n\n## Search scope\n\n%s\n\n## Sessions\n\n%s"
            query scope-text session-blocks)))

(defun agent-log--search-format-session-blocks (sessions index)
  "Format SESSIONS into markdown blocks using INDEX for summaries."
  (mapconcat
   (lambda (session)
     (let* ((sid (car session))
            (meta (cdr session))
            (entry (gethash sid index))
            (ts (plist-get meta :timestamp))
            (project (agent-log--short-project (plist-get meta :project)))
            (date (if (numberp ts)
                      (format-time-string "%Y-%m-%d %H:%M" (/ ts 1000))
                    "unknown"))
            (oneline (or (plist-get entry :summary-oneline) ""))
            (summary (or (plist-get entry :summary) "")))
       (format "### %s\n**Project**: %s | **Date**: %s\n**Summary**: %s\n%s"
               sid project date oneline summary)))
   sessions "\n\n"))

(defun agent-log--search-format-scope (scope total matched sent)
  "Format SCOPE as a human-readable description.
TOTAL is the number of summarized sessions in the archive.
MATCHED is the number that passed the scope filter.  SENT is the
number actually included (may be less than MATCHED due to budget)."
  (let* ((projects (plist-get scope :projects))
         (date-after (plist-get scope :date-after))
         (date-before (plist-get scope :date-before))
         (proj-desc (if (equal projects "all") "all projects"
                      (format "projects: %s" (string-join projects ", "))))
         (date-desc (agent-log--search-format-date-range
                     date-after date-before))
         (count-desc (if (< sent matched)
                         (format "%d of %d matched, showing %d most recent"
                                 matched total sent)
                       (format "%d of %d summarized sessions"
                               matched total))))
    (format "%s, %s (%s)" proj-desc date-desc count-desc)))

(defun agent-log--search-session-limit (index sessions)
  "Return the maximum number of SESSIONS that fit the token budget.
INDEX provides the summaries used to estimate per-session size."
  (let* ((budget (when (eq (car agent-log-search-budget) 'tokens)
                   (cdr agent-log-search-budget)))
         (overhead 500)
         (available (- (or budget 50000) overhead))
         (avg-tokens (agent-log--search-estimate-avg-tokens
                      index sessions)))
    (max 10 (/ available avg-tokens))))

(defun agent-log--search-estimate-avg-tokens (index sessions)
  "Estimate the average token count per session block.
INDEX provides the summaries.  SESSIONS is the list to sample."
  (let* ((sample (seq-take sessions (min 20 (length sessions))))
         (total-chars
          (seq-reduce
           (lambda (acc session)
             (let* ((sid (car session))
                    (entry (gethash sid index))
                    (oneline (or (plist-get entry :summary-oneline) ""))
                    (summary (or (plist-get entry :summary) "")))
               (+ acc (length sid) (length oneline) (length summary) 80)))
           sample 0)))
    (max 1 (/ (/ total-chars (max 1 (length sample))) 4))))

(defun agent-log--search-format-date-range (after before)
  "Format date range from AFTER and BEFORE epoch-ms values."
  (cond
   ((and after before)
    (format "from %s to %s"
            (agent-log--search-format-epoch-date after)
            (agent-log--search-format-epoch-date before)))
   (after
    (format "from %s onward"
            (agent-log--search-format-epoch-date after)))
   (before
    (format "up to %s"
            (agent-log--search-format-epoch-date before)))
   (t "all dates")))

(defun agent-log--search-format-epoch-date (epoch-ms)
  "Format EPOCH-MS (milliseconds) as a YYYY-MM-DD date string."
  (format-time-string "%Y-%m-%d" (/ epoch-ms 1000)))

(defun agent-log--search-send-selection
    (query filtered-sessions index scope total matched stage1-cost)
  "Send the stage 2 selection request for QUERY over FILTERED-SESSIONS.
INDEX is the session index for looking up summaries.  SCOPE is the
stage 1 narrowing plist.  TOTAL is the pre-filter session count.
MATCHED is the number of sessions that passed the scope filter.
STAGE1-COST is the dollar cost of the scope request."
  (let* ((n (length filtered-sessions))
         (prompt (agent-log--search-ensure-utf-8
                  (agent-log--search-build-selection-prompt
                   query filtered-sessions index scope total matched)))
         (system agent-log--search-system-message)
         (resolved (agent-log--resolve-search-backend-and-model))
         (gptel-backend (car resolved))
         (gptel-model (cdr resolved))
         (gptel-use-tools nil))
    (if (agent-log--search-check-budget prompt system gptel-model)
        (progn
          (message "Searching %d session(s) with %s..." n gptel-model)
          (gptel-request prompt
            :system system
            :callback
            (lambda (response info)
              (agent-log--search-selection-callback
               response (+ (or stage1-cost 0)
                           (or (agent-log--search-cost info) 0))))))
      (message "Search aborted"))))

(defun agent-log--search-ensure-utf-8 (str)
  "Re-encode STR as UTF-8, replacing invalid bytes.
Prevents `json-serialize' from failing on raw-byte strings."
  (decode-coding-string (encode-coding-string str 'utf-8 t) 'utf-8))

(defun agent-log--search-cost (info)
  "Extract the dollar cost from gptel callback INFO.
Returns nil if `gptel-plus' is unavailable."
  (when (and (require 'gptel-plus nil t)
             (fboundp 'gptel-plus-compute-cost))
    (gptel-plus-compute-cost info)))

(defun agent-log--search-selection-callback (response total-cost)
  "Handle the stage 2 RESPONSE.
TOTAL-COST is the combined dollar cost of both stages."
  (cond
   ((stringp response)
    (agent-log--search-display-results response total-cost))
   ((null response)
    (message "agent-log: search request failed (nil response)"))))

(defvar agent-log-search-link-map
  (let ((map (make-sparse-keymap)))
    (define-key map [mouse-1] #'agent-log-search-follow-link)
    (define-key map (kbd "RET") #'agent-log-search-follow-link)
    map)
  "Keymap for clickable session links in search results.")

(defvar agent-log-search-mode-map
  (let ((map (make-sparse-keymap)))
    (define-key map (kbd "q") #'quit-window)
    (define-key map (kbd "RET") #'agent-log-search-follow-link)
    map)
  "Keymap for `agent-log-search-mode'.")

(define-derived-mode agent-log-search-mode markdown-view-mode "Agent-Log-Search"
  "Mode for displaying AI search results over session logs.
Session references are clickable links that open the rendered log."
  :group 'agent-log
  (setq-local buffer-read-only t))

(defun agent-log--search-display-results (narrative &optional total-cost)
  "Display NARRATIVE in the `*agent-log-search*' buffer.
When TOTAL-COST is non-nil and positive, append a cost line."
  (let ((buf (get-buffer-create "*agent-log-search*")))
    (with-current-buffer buf
      (let ((inhibit-read-only t))
        (erase-buffer)
        (insert narrative)
        (when (and total-cost (> total-cost 0))
          (goto-char (point-max))
          (insert (format "\n\n---\n*Search cost: $%.4f*\n" total-cost)))
        (agent-log--search-buttonize-links)
        (goto-char (point-min)))
      (let ((markdown-mode-hook nil)
            (markdown-view-mode-hook nil)
            (after-change-major-mode-hook
             (remq 'flycheck-global-mode-enable-in-buffers
                   after-change-major-mode-hook)))
        (agent-log-search-mode))
      (set-buffer-modified-p nil))
    (pop-to-buffer buf)))

(defconst agent-log--uuid-regexp
  "[0-9a-f]\\{8\\}-[0-9a-f]\\{4\\}-[0-9a-f]\\{4\\}-[0-9a-f]\\{4\\}-[0-9a-f]\\{12\\}"
  "Regexp matching a UUID.")

(defun agent-log--search-buttonize-links ()
  "Make session UUIDs in the buffer clickable.
First pass: replace markdown links `[text](UUID)' with clickable TEXT.
Second pass: buttonize any remaining bare UUIDs.
Uses overlays for the link face so that `markdown-mode' font-lock
does not overwrite it."
  (save-excursion
    ;; Pass 1: markdown links [desc](UUID) — work backward.
    (goto-char (point-max))
    (let ((md-re (concat "\\[\\([^]]+\\)](\\(" agent-log--uuid-regexp "\\))")))
      (while (re-search-backward md-re nil t)
        (let ((desc (match-string 1))
              (sid (match-string 2))
              (beg (match-beginning 0))
              (end (match-end 0)))
          (delete-region beg end)
          (goto-char beg)
          (agent-log--search-insert-link desc sid))))
    ;; Pass 2: bare UUIDs not already buttonized — work backward.
    (goto-char (point-max))
    (while (re-search-backward agent-log--uuid-regexp nil t)
      (unless (get-text-property (match-beginning 0) 'agent-log-search-session-id)
        (let ((sid (match-string 0))
              (beg (match-beginning 0))
              (end (match-end 0)))
          (delete-region beg end)
          (goto-char beg)
          (agent-log--search-insert-link sid sid))))))

(defun agent-log--search-insert-link (text session-id)
  "Insert TEXT as a clickable link to SESSION-ID.
Text properties handle interaction (click, keymap, help-echo).
An overlay handles the face so that font-lock cannot overwrite it."
  (let ((start (point)))
    (insert (propertize text
                        'agent-log-search-session-id session-id
                        'mouse-face 'highlight
                        'help-echo (format "mouse-1: open session %s" session-id)
                        'keymap agent-log-search-link-map))
    (let ((ov (make-overlay start (point) nil t nil)))
      (overlay-put ov 'face 'link)
      (overlay-put ov 'evaporate t))))

(defun agent-log-search-follow-link ()
  "Open the session log for the link at point."
  (interactive)
  (let ((sid (get-text-property (point) 'agent-log-search-session-id)))
    (if (null sid)
        (user-error "No session link at point")
      (let ((session (assoc sid agent-log--search-sessions-cache)))
        (if session
            (agent-log--open-rendered (car session) (cdr session))
          (agent-log-open-session sid))))))

;;;###autoload
(defun agent-log-search (query)
  "Search session logs using AI with natural language QUERY.
Stage 1 narrows the search scope by project and date range.
Stage 2 selects relevant sessions and produces a narrative with
clickable links to the matching logs."
  (interactive "sSearch logs: ")
  (unless (require 'gptel nil t)
    (user-error "Package `gptel' is required for AI search"))
  (let* ((sessions (agent-log--read-all-sessions))
         (index (agent-log--read-index)))
    (let* ((metadata (agent-log--search-gather-metadata sessions index))
           (unsummarized (plist-get metadata :unsummarized))
           (summarized (plist-get metadata :summarized))
           (sweep-started nil))
      (when (zerop summarized)
        (user-error "%s" (agent-log--search-no-summaries-message metadata)))
      (when (> unsummarized 0)
        (setq sweep-started
              (agent-log--maybe-start-auto-summary-sweep sessions))
        (unless (y-or-n-p
                 (agent-log--search-unsummarized-prompt
                  unsummarized sweep-started))
          (user-error "Search aborted")))
      (setq agent-log--search-sessions-cache sessions
            agent-log--search-index-cache index)
      (let* ((scope-prompt (agent-log--search-build-scope-prompt query metadata))
             (resolved (agent-log--resolve-search-scope-backend-and-model))
             (gptel-backend (car resolved))
             (gptel-model (cdr resolved))
             (gptel-use-tools nil))
        (message "Analyzing search scope with %s..." gptel-model)
        (gptel-request scope-prompt
          :system agent-log--search-scope-system-message
          :callback
          (lambda (response info)
            (agent-log--search-scope-callback
             response query sessions index summarized
             (agent-log--search-cost info))))))))

(defun agent-log--search-unsummarized-prompt (count sweep-started)
  "Return the search confirmation prompt for COUNT unsummarized sessions.
SWEEP-STARTED non-nil means a background summary sweep was started."
  (concat
   (format "%d session(s) lack usable summaries and will be excluded" count)
   (if sweep-started
       "; a background summary sweep has been started"
     "")
   ". Continue? "))

(defun agent-log--search-no-summaries-message (metadata)
  "Return the user-facing search error for METADATA."
  (let ((legacy-summaries (or (plist-get metadata :legacy-summaries) 0))
        (empty-summaries (or (plist-get metadata :empty-summaries) 0)))
    (cond
     ((> legacy-summaries 0)
      (format "%d existing session summaries predate freshness tracking; run `agent-log-summarize-sessions' to refresh them before search"
              legacy-summaries))
     ((> empty-summaries 0)
      (format "No sessions have searchable summaries; %d current summaries are empty-session markers"
              empty-summaries))
     (t "No sessions have current summaries; run `agent-log-summarize-sessions' first"))))

(defun agent-log--search-scope-callback
    (response query sessions index total stage1-cost)
  "Handle the stage 1 scope RESPONSE.
QUERY is the original search query.  SESSIONS and INDEX are the
full session list and index for filtering.  TOTAL is the number
of summarized sessions before filtering.  STAGE1-COST is the
dollar cost of the scope request."
  (let ((scope (or (and (stringp response)
                        (agent-log--search-parse-scope-response response))
                   ;; Fallback: include everything.
                   (list :projects "all" :date-after nil :date-before nil))))
    (let* ((filtered (agent-log--search-apply-scope sessions index scope))
           (matched (length filtered))
           (limit (agent-log--search-session-limit index filtered))
           (sent (if (> matched limit)
                     (seq-take filtered limit)
                   filtered)))
      (if (null filtered)
          (agent-log--search-display-results
           "No sessions with summaries matched the search scope.")
        (agent-log--search-send-selection
         query sent index scope total matched stage1-cost)))))

;;;;; Resume session

(defun agent-log--extract-session-id-from-buffer ()
  "Extract session ID from the front-matter comment of the current buffer."
  (agent-log--extract-front-matter-field "session"))

(defun agent-log--extract-source-file-from-buffer ()
  "Extract source JSONL file from the front-matter comment."
  (agent-log--extract-front-matter-field "source"))

(defun agent-log--extract-front-matter-field (field)
  "Extract FIELD from a rendered front-matter HTML comment."
  (save-excursion
    (goto-char (point-min))
    (when (re-search-forward
           (format "<!-- %s: \\(.+?\\) -->" (regexp-quote field)) nil t)
      (match-string-no-properties 1))))

(defun agent-log-resume-session ()
  "Resume the session for the current buffer in the coding agent."
  (interactive)
  (agent-log--hydrate-current-rendered-buffer)
  (let ((session-id (or agent-log--session-id
                        (agent-log--extract-session-id-from-buffer))))
    (unless session-id
      (user-error "No session ID found in current buffer"))
    (unless agent-log--backend
      (user-error "No backend associated with this buffer"))
    (agent-log--resume-session agent-log--backend session-id)))

(defun agent-log--hydrate-current-rendered-buffer ()
  "Populate rendered-log buffer locals from front matter when possible."
  (let* ((source (or agent-log--source-file
                     (agent-log--extract-source-file-from-buffer)))
         (backend-name (agent-log--extract-front-matter-field "backend"))
         (backend
          (or agent-log--backend
              (and backend-name
                   (seq-find
                    (lambda (candidate)
                      (string=
                       backend-name
                       (symbol-name (agent-log-backend-key candidate))))
                    (agent-log--active-backend-instances)))
              (and source
                   (agent-log--backend-for-source-file
                    source (agent-log--active-backend-instances))))))
    (when source
      (setq-local agent-log--source-file source))
    (when backend
      (setq-local agent-log--backend backend))
    (unless agent-log--session-id
      (setq-local agent-log--session-id
                  (agent-log--extract-session-id-from-buffer)))
    (when (and backend source (file-exists-p source)
               (not (and agent-log--session-project
                         (not (string-empty-p agent-log--session-project))
                         (file-directory-p agent-log--session-project))))
      (setq-local agent-log--session-project
                  (agent-log--project-from-source-file source backend)))))

(defun agent-log--project-from-source-file (source backend)
  "Return the project directory recorded in SOURCE for BACKEND."
  (let (agent-log--session-date
        agent-log--session-project)
    (agent-log--extract-session-metadata
     backend
     (agent-log--read-metadata-records source backend))
    (when (and agent-log--session-project
               (not (string-empty-p agent-log--session-project))
               (file-directory-p agent-log--session-project))
      agent-log--session-project)))

;;;;; Transient menu

(transient-define-suffix agent-log-cycle-show-thinking ()
  "Cycle `agent-log-show-thinking' through hidden → collapsed → visible."
  :description (lambda ()
                 (format "Show thinking: %s"
                         (propertize (symbol-name agent-log-show-thinking)
                                     'face 'transient-value)))
  :transient t
  (interactive)
  (setq agent-log-show-thinking
        (pcase agent-log-show-thinking
          ('hidden 'collapsed)
          ('collapsed 'visible)
          ('visible 'hidden)))
  (when (derived-mode-p 'agent-log-mode)
    (agent-log--collapse-as-configured))
  (message "Show thinking → %s" agent-log-show-thinking))

(transient-define-suffix agent-log-cycle-show-tools ()
  "Cycle `agent-log-show-tools' through hidden → collapsed → visible."
  :description (lambda ()
                 (format "Show tools: %s"
                         (propertize (symbol-name agent-log-show-tools)
                                     'face 'transient-value)))
  :transient t
  (interactive)
  (setq agent-log-show-tools
        (pcase agent-log-show-tools
          ('hidden 'collapsed)
          ('collapsed 'visible)
          ('visible 'hidden)))
  (when (derived-mode-p 'agent-log-mode)
    (agent-log--collapse-as-configured))
  (message "Show tools → %s" agent-log-show-tools))

(transient-define-suffix agent-log-toggle-live-update ()
  "Toggle `agent-log-live-update'."
  :description (lambda ()
                 (format "Live update: %s"
                         (propertize (if agent-log-live-update "on" "off")
                                     'face 'transient-value)))
  :transient t
  (interactive)
  (setq agent-log-live-update (not agent-log-live-update))
  (message "Live update → %s" (if agent-log-live-update "on" "off")))

(transient-define-suffix agent-log-toggle-group-by-project ()
  "Toggle `agent-log-group-by-project'."
  :description (lambda ()
                 (format "Group by project: %s"
                         (propertize (if agent-log-group-by-project "on" "off")
                                     'face 'transient-value)))
  :transient t
  (interactive)
  (setq agent-log-group-by-project (not agent-log-group-by-project))
  (message "Group by project → %s"
           (if agent-log-group-by-project "on" "off")))

(transient-define-suffix agent-log-cycle-session-sort-key ()
  "Cycle `agent-log-session-sort-key' through creation and modification time."
  :description (lambda ()
                 (format "Sort sessions: %s"
                         (propertize
                          (pcase agent-log-session-sort-key
                            ('modification-time "modified")
                            (_ "created"))
                          'face 'transient-value)))
  :transient t
  (interactive)
  (setq agent-log-session-sort-key
        (pcase agent-log-session-sort-key
          ('creation-time 'modification-time)
          (_ 'creation-time)))
  (message "Sort sessions → %s"
           (pcase agent-log-session-sort-key
             ('modification-time "modified")
             (_ "created"))))

;;;###autoload (autoload 'agent-log-menu "agent-log" nil t)
(transient-define-prefix agent-log-menu ()
  "Transient menu for Agent Log commands."
  [["Open"
    ("b" "Browse logs" agent-log-browse-sessions)
    ("l" "Open log: latest session" agent-log-open-latest)
    ("c" "Open log: current session" agent-log-open-current-session)
    ("r" "Resume session from current log" agent-log-resume-session)
    ("d" "Open log directory" agent-log-open-directory)]
   ["Navigate"
    :if (lambda () (derived-mode-p 'agent-log-mode))
    ("n" "Next turn" agent-log-next-turn)
    ("p" "Previous turn" agent-log-previous-turn)
    ("TAB" "Toggle section at point" agent-log-toggle-section)
    ("C" "Collapse all sections" agent-log-collapse-all)
    ("E" "Expand all sections" agent-log-expand-all)
    ("G" "Re-render from source" agent-log-refresh)
    ("w" "Copy current turn" agent-log-copy-turn)]
   ["Sync & AI"
    ("y" "Sync all" agent-log-sync-sessions)
    ("a" "Audit rendered index" agent-log-rendered-index-audit)
    ("Y" "Repair rendered index" agent-log-repair-rendered-index)
    ("K" "Clean test index entries" agent-log-clean-test-index-entries)
    ("s" "Summarize sessions" agent-log-summarize-sessions)
    ("S" "Recover rendered-only summaries" agent-log-recover-rendered-only-summaries)
    ("x" "Stop summarizing" agent-log-stop-summarize-sessions)
    ("R" "Rename sessions from summaries" agent-log-rename-sessions)
    ("/" "Search sessions with AI" agent-log-search)]
   ["Settings"
    ("-t" agent-log-cycle-show-thinking)
    ("-o" agent-log-cycle-show-tools)
    ("-u" agent-log-toggle-live-update)
    ("-g" agent-log-toggle-group-by-project)
    ("-m" agent-log-cycle-session-sort-key)]])

(with-eval-after-load 'agent
  (with-eval-after-load 'agent-log
    (require 'agent-log-agent)))

(provide 'agent-log)
;;; agent-log.el ends here
