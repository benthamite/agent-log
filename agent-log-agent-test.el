;;; agent-log-agent-test.el --- Tests for the agent bridge  -*- lexical-binding: t; -*-

;; Tests for agent-log-agent.el, the optional bridge to the `agent'
;; package.  They live apart from agent-log-test.el so that the main
;; suite stays loadable without `agent' installed; `make test-bridge'
;; runs this file, and only this file requires `agent'.

;;; Code:

(require 'ert)
(require 'cl-lib)
(require 'agent)
(require 'agent-log)
(require 'agent-log-agent)

;;;;; Test helpers

(defmacro agent-log-agent-test--with-session (session &rest body)
  "Execute BODY with `agent-session' returning SESSION for any buffer.
Binding the accessor rather than building a live session buffer keeps
these tests independent of how `agent' decides a buffer is a session."
  (declare (indent 1) (debug t))
  `(cl-letf (((symbol-function 'agent-session) (lambda (&optional _buffer)
                                                 ,session)))
     ,@body))

(defmacro agent-log-agent-test--with-onelines (entries &rest body)
  "Execute BODY with ENTRIES as the one-line summary cache.
ENTRIES is an alist of (SESSION-ID . ONELINE)."
  (declare (indent 1) (debug t))
  `(let ((agent-log--session-oneline-cache (make-hash-table :test #'equal)))
     (dolist (entry ,entries)
       (puthash (car entry) (cdr entry) agent-log--session-oneline-cache))
     ,@body))

;;;;; Switcher annotations

(ert-deftest agent-log-agent-test-annotation/returns-stored-summary ()
  "Annotate a live session with the summary stored under its id."
  (agent-log-agent-test--with-onelines '(("s1" . "Fix the parser"))
    (agent-log-agent-test--with-session (agent-session-create
                                         :backend 'claude-code :id "s1")
      (should (equal (agent-log-agent--session-annotation (current-buffer))
                     "Fix the parser")))))

(ert-deftest agent-log-agent-test-annotation/no-session-is-nil ()
  "Return nil for a buffer that is not an agent session."
  (agent-log-agent-test--with-onelines '(("s1" . "Fix the parser"))
    (agent-log-agent-test--with-session nil
      (should-not (agent-log-agent--session-annotation (current-buffer))))))

(ert-deftest agent-log-agent-test-annotation/no-session-id-is-nil ()
  "Return nil for a session whose id `agent' has not learned yet.
A session buffer exists from the moment the process starts, but its id
arrives later, so this is the ordinary state of a new session rather
than an error."
  (agent-log-agent-test--with-onelines '(("s1" . "Fix the parser"))
    (agent-log-agent-test--with-session (agent-session-create
                                         :backend 'claude-code :id nil)
      (should-not (agent-log-agent--session-annotation (current-buffer))))))

(ert-deftest agent-log-agent-test-annotation/unsummarized-session-is-nil ()
  "Return nil for a live session the archive has not summarized."
  (agent-log-agent-test--with-onelines '(("s1" . "Fix the parser"))
    (agent-log-agent-test--with-session (agent-session-create
                                         :backend 'claude-code :id "s2")
      (should-not (agent-log-agent--session-annotation (current-buffer))))))

(ert-deftest agent-log-agent-test-annotation/is-installed ()
  "Install the annotation provider into the rendering hook of `agent'."
  (should (memq #'agent-log-agent--session-annotation
                agent-session-annotation-functions)))

(ert-deftest agent-log-agent-test-annotation/keeps-another-provider ()
  "Leave an annotation function already on the hook in place.
Loading this file with someone else's function installed is the
ordinary case of Agent Log loading after a user's init, and claiming
the hook rather than joining it would drop that function silently.
The source file is loaded again for real rather than its installation
form copied here, so that returning the bridge to `setq' fails this
test.  It is named with its `.el' extension on purpose: a byte-compiled
copy left in the directory is what `locate-library' would answer with,
and this test would then pass against whatever that stale file said."
  (let ((agent-session-annotation-functions (list #'ignore)))
    (load (locate-file "agent-log-agent.el" load-path) nil t)
    (should (memq #'ignore agent-session-annotation-functions))
    (should (memq #'agent-log-agent--session-annotation
                  agent-session-annotation-functions))))

;;;;; Session names

(ert-deftest agent-log-agent-test-name/new-summary-reaches-agent ()
  "A rebuilt cache has `agent' name its sessions, with the stored names."
  (let* ((dir (make-temp-file "agent-log-name" t))
         (agent-log-rendered-directory dir)
         (agent-log--session-oneline-cache nil)
         (agent-log--session-name-cache nil)
         (agent-log--session-oneline-cache-state nil)
         (agent-session-name-functions agent-session-name-functions)
         (index (make-hash-table :test #'equal))
         offered)
    (unwind-protect
        (progn
          (puthash "s1" '(:summary-oneline "Fix it" :summary-name "parser-fix")
                   index)
          (agent-log--write-index index)
          (agent-log-agent--offer-session-names t)
          (agent-log-agent-test--with-session
              (agent-session-create :backend 'claude-code :id "s1")
            (cl-letf (((symbol-function 'agent-name-sessions)
                       (lambda ()
                         (push (run-hook-with-args-until-success
                                'agent-session-name-functions (current-buffer))
                               offered))))
              (agent-log-refresh-session-onelines)))
          (should (equal offered '("parser-fix"))))
      (delete-directory dir t))))

(ert-deftest agent-log-agent-test-name/offered-only-with-auto-summaries ()
  "Names are offered to `agent' only while summaries are automatic.
With the offer standing `agent' no longer asks for a session's name, so
an offer nothing would ever fulfill leaves sessions without one."
  (let ((agent-session-name-functions nil)
        (saved (default-value 'agent-log-auto-summarize-sessions)))
    (unwind-protect
        (progn
          (set-default 'agent-log-auto-summarize-sessions t)
          (should (memq #'agent-log-agent--session-name
                        agent-session-name-functions))
          (let ((agent-log-auto-summarize-sessions nil))
            (should (memq #'agent-log-agent--session-name
                          agent-session-name-functions)))
          (set-default 'agent-log-auto-summarize-sessions nil)
          (should-not agent-session-name-functions))
      (set-default 'agent-log-auto-summarize-sessions saved))))

(ert-deftest agent-log-agent-test-name/finished-worker-refreshes-when-idle ()
  "A finished summary worker refreshes only past the idle timer's delay."
  (should (memq #'agent-log-agent--refresh-onelines-if-idle
                agent-log-summary-worker-finished-hook))
  (pcase-dolist (`(,idle ,delay ,expected)
                 '((nil 5 0) (2 5 0) (60 5 1) (60 nil 0)))
    (let ((agent-log-oneline-refresh-idle-delay delay)
          (refreshes 0))
      (cl-letf (((symbol-function 'current-idle-time)
                 (lambda () (and idle (seconds-to-time idle))))
                ((symbol-function 'agent-log-refresh-session-onelines)
                 (lambda (&rest _) (cl-incf refreshes))))
        (agent-log-agent--refresh-onelines-if-idle))
      (should (= refreshes expected)))))

(ert-deftest agent-log-agent-test-switch-to-live/shows-buffer-in-place ()
  "A live session takes the selected window, or the window showing it.
Popping it to another window split the frame, while resuming a session
that is not live replaces the log window."
  (save-window-excursion
    (delete-other-windows)
    (let ((log (generate-new-buffer " *agent-log-test-log*"))
          (session (generate-new-buffer " *agent-log-test-session*")))
      (unwind-protect
          (cl-letf (((symbol-function 'agent-log-agent--session-info)
                     (lambda (_backend _id) (list :buffer session :state 'idle))))
            (switch-to-buffer log)
            (should (agent-log-agent--switch-to-live 'claude-code "id"))
            (should (one-window-p))
            (should (eq (window-buffer (selected-window)) session))
            (switch-to-buffer log)
            (let ((log-window (selected-window))
                  (other (split-window)))
              (set-window-buffer other session)
              (agent-log-agent--switch-to-live 'claude-code "id")
              (should (eq (selected-window) other))
              (should (eq (window-buffer log-window) log))
              (should (= (length (window-list)) 2))))
        (kill-buffer log)
        (kill-buffer session)))))

(provide 'agent-log-agent-test)
;;; agent-log-agent-test.el ends here

(ert-deftest agent-log-agent-test-resume/codex-discovery-continuation ()
  "Dispatch only after discovery, avoiding a session that became live."
  (require 'agent-log-codex)
  (dolist (became-live '(nil t))
    (let ((agent-log-codex--exact-resume-paths (make-hash-table :test #'equal))
          continuation live started)
      (cl-letf (((symbol-function 'agent-log-agent--switch-to-live)
                 (lambda (&rest _) live))
                ((symbol-function 'agent-backend) (lambda (_) t))
                ((symbol-function 'agent-log-codex--call-with-resume-session)
                 (lambda (_backend _id function) (setq continuation function)))
                ((symbol-function 'agent-log-agent--resume)
                 (lambda (&rest args) (setq started args))))
        (agent-log--resume-session agent-log-codex--instance "session")
        (should continuation)
        (should-not started)
        (setq live became-live)
        (puthash "session" "/tmp/exact.jsonl" agent-log-codex--exact-resume-paths)
        (funcall continuation "/tmp/project/")
        (if became-live
            (progn
              (should-not started)
              (should-not (gethash "session" agent-log-codex--exact-resume-paths)))
          (should (equal started '(codex "/tmp/project/" "session"))))))))
