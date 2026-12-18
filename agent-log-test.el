;;; agent-log-test.el --- Tests for agent-log  -*- lexical-binding: t; -*-

;; Tests for agent-log.el: JSONL parsing, rendering, index management,
;; tool summarization, live updates, timestamps, and session metadata.

;;; Code:

(require 'ert)
(require 'agent-log)
(require 'agent-log-claude)
(require 'agent-log-codex)
(require 'agent-log-codex-repair)
(require 'agent-log-redact)

;;;;; Test helpers

(defvar agent-log-test--claude-backend agent-log-claude--instance
  "Claude backend instance for use in tests.")

(defvar agent-log-test--dir nil
  "Temporary directory for the current test.")

(defmacro agent-log-test--with-temp-dir (&rest body)
  "Execute BODY with a temporary directory bound to `agent-log-test--dir'.
Cleans up afterwards."
  (declare (indent 0) (debug t))
  `(let ((agent-log-test--dir (make-temp-file "agent-log-test-" t)))
     (unwind-protect
         (progn ,@body)
       (delete-directory agent-log-test--dir t))))

(defun agent-log-test--write-file (name content)
  "Write CONTENT to file NAME under `agent-log-test--dir'."
  (let ((path (expand-file-name name agent-log-test--dir)))
    (make-directory (file-name-directory path) t)
    (with-temp-file path
      (insert content))
    path))

(defun agent-log-test--write-bytes (file bytes &optional append)
  "Write BYTES to FILE as they are, at its end when APPEND is non-nil."
  (let ((coding-system-for-write 'no-conversion))
    (write-region bytes nil file append 'quiet)))

(defun agent-log-test--file-text (file)
  "Return the text of FILE, which is UTF-8."
  (with-temp-buffer
    (let ((coding-system-for-read 'utf-8-unix))
      (insert-file-contents file))
    (buffer-string)))

(defun agent-log-test--line (&rest record)
  "Return the line a log has for RECORD, a plist, as UTF-8 bytes."
  (concat (json-serialize record) "\n"))

(defun agent-log-test--item (&rest payload)
  "Return the line a Codex log has for a response item with PAYLOAD."
  (agent-log-test--line :type "response_item" :timestamp "2026-01-01T00:00:00Z"
                        :payload payload))

(defun agent-log-test--said (key role text)
  "Return the line of a log of backend KEY in which ROLE says TEXT.
KEY is `claude-code' or `codex'."
  (if (eq key 'codex)
      (agent-log-test--item
       :type "message" :role role
       :content (vector (list :type (if (equal role "user")
                                        "input_text"
                                      "output_text")
                              :text text)))
    (agent-log-test--line :type role :timestamp "2026-01-01T00:00:00Z" :cwd "/p"
                          :message
                          (list :role role
                                :content (if (equal role "user")
                                             text
                                           (vector (list :type "text"
                                                         :text text)))))))

(defun agent-log-test--backend (key)
  "Return a backend of type KEY that owns the logs in `agent-log-test--dir'."
  (funcall (if (eq key 'codex) #'agent-log--make-codex #'agent-log--make-claude)
           :name "Test" :key key :directory agent-log-test--dir))

(defun agent-log-test--make-entry (type role content &optional timestamp)
  "Build a conversation entry plist.
TYPE is \"user\" or \"assistant\", ROLE matches, CONTENT is
the message content (string or list)."
  (let ((entry (list :type type
                     :message (list :role role :content content))))
    (when timestamp
      (plist-put entry :timestamp timestamp))
    entry))

(defun agent-log-test--user-entry (content &optional timestamp)
  "Build a user conversation entry with CONTENT."
  (agent-log-test--make-entry "user" "user" content timestamp))

(defun agent-log-test--assistant-entry (content &optional timestamp)
  "Build an assistant conversation entry with CONTENT."
  (agent-log-test--make-entry "assistant" "assistant" content timestamp))

(defun agent-log-test--summary-entry (metadata oneline &optional summary)
  "Return a current summary index entry for METADATA and ONELINE.
SUMMARY defaults to ONELINE."
  (pcase-let ((`(,size . ,mtime) (agent-log--session-jsonl-state metadata)))
    (list :summary (or summary oneline)
          :summary-oneline oneline
          :summary-conversation-hash
          (agent-log--session-conversation-hash metadata)
          :summary-jsonl-size size
          :summary-jsonl-mtime mtime)))

(defun agent-log-test--legacy-summary-entry (metadata oneline &optional summary)
  "Return a v1 summary index entry for METADATA and ONELINE.
SUMMARY defaults to ONELINE."
  (let* ((backend (plist-get metadata :backend))
         (file (plist-get metadata :file))
         (text (agent-log--conversation-text-from-file file backend)))
    (list :summary (or summary oneline)
          :summary-oneline oneline
          :summary-conversation-hash
          (agent-log--conversation-text-hash-with-version text 1))))

;;;;; Reading logs

(ert-deftest agent-log-test-read-log ()
  "Each record comes with where it starts and ends, and bad lines are skipped."
  (agent-log-test--with-temp-dir
    (let ((log (expand-file-name "log.jsonl" agent-log-test--dir)))
      (agent-log-test--write-bytes
       log (encode-coding-string
            "{\"a\":\"é\"}\nbad\n\n[1]\n{\"b\":[1,2]}\n{\"c\":" 'utf-8))
      (should (equal (agent-log--read-log log)
                     '(((:log-start 0 :log-end 11 :a "é")
                        (:log-start 20 :log-end 32 :b (1 2)))
                       . 32)))
      (should (equal (agent-log--read-log log 11)
                     '(((:log-start 20 :log-end 32 :b (1 2))) . 32)))
      (agent-log-test--write-bytes log "3}" t)
      (should (equal (agent-log--read-log log 32)
                     '(((:log-start 32 :log-end 39 :c 3)) . 39))))))

;;;;; Entry classification

(ert-deftest agent-log-test-conversation-entry-p/user ()
  "Recognizes user entries."
  (let ((entry (list :type "user" :message (list :content "hello"))))
    (should (agent-log--conversation-entry-p agent-log-test--claude-backend entry))))

(ert-deftest agent-log-test-conversation-entry-p/assistant ()
  "Recognizes assistant entries."
  (let ((entry (list :type "assistant" :message (list :content "hi"))))
    (should (agent-log--conversation-entry-p agent-log-test--claude-backend entry))))

(ert-deftest agent-log-test-conversation-entry-p/progress-excluded ()
  "Excludes progress entries."
  (let ((entry (list :type "progress")))
    (should-not (agent-log--conversation-entry-p agent-log-test--claude-backend entry))))

(ert-deftest agent-log-test-conversation-entry-p/system-entry-excluded ()
  "Excludes system-generated user entries."
  (let ((entry (list :type "user"
                     :message (list :content "<command-name>/commit</command-name>"))))
    (should-not (agent-log--conversation-entry-p agent-log-test--claude-backend entry))))

(ert-deftest agent-log-test-system-entry-p/command-name ()
  "Detects <command-name> system tag."
  (let ((entry (list :message (list :content "<command-name>/commit</command-name>"))))
    (should (agent-log--system-entry-p agent-log-test--claude-backend entry))))

(ert-deftest agent-log-test-system-entry-p/task-notification ()
  "Detects <task-notification> system tag."
  (let ((entry (list :message (list :content "<task-notification>done</task-notification>"))))
    (should (agent-log--system-entry-p agent-log-test--claude-backend entry))))

(ert-deftest agent-log-test-system-entry-p/teammate-message ()
  "Detects <teammate-message> system tag."
  (let ((entry (list :message (list :content "<teammate-message from=\"agent\">hi</teammate-message>"))))
    (should (agent-log--system-entry-p agent-log-test--claude-backend entry))))

(ert-deftest agent-log-test-system-entry-p/local-command-stdout ()
  "Detects <local-command-stdout> system tag."
  (let ((entry (list :message (list :content "<local-command-stdout>output</local-command-stdout>"))))
    (should (agent-log--system-entry-p agent-log-test--claude-backend entry))))

(ert-deftest agent-log-test-system-entry-p/normal-user-message ()
  "Does not flag normal user messages as system."
  (let ((entry (list :message (list :content "Fix the bug in main.py"))))
    (should-not (agent-log--system-entry-p agent-log-test--claude-backend entry))))

(ert-deftest agent-log-test-system-entry-p/non-string-content ()
  "Does not flag entries with non-string content as system."
  (let ((entry (list :message (list :content '((:type "text" :text "hello"))))))
    (should-not (agent-log--system-entry-p agent-log-test--claude-backend entry))))

(ert-deftest agent-log-test-system-entry-p/leading-whitespace ()
  "Detects system tags with leading whitespace."
  (let ((entry (list :message (list :content "  <command-name>/foo</command-name>"))))
    (should (agent-log--system-entry-p agent-log-test--claude-backend entry))))

(ert-deftest agent-log-test-system-entry-p/tag-with-space-after ()
  "Detects system tags that have a space after the tag name (e.g. attributes)."
  (let ((entry (list :message (list :content "<command-message type=\"info\">hello</command-message>"))))
    (should (agent-log--system-entry-p agent-log-test--claude-backend entry))))

(ert-deftest agent-log-test-filter-conversation/mixed-entries ()
  "Filters to only user and assistant entries, excluding system entries."
  (let* ((entries (list (list :type "progress" :cwd "/tmp")
                        (list :type "user" :message (list :content "hello"))
                        (list :type "user" :message (list :content "<command-name>/foo</command-name>"))
                        (list :type "assistant" :message (list :content "hi"))
                        (list :type "result")))
         (filtered (agent-log--filter-conversation agent-log-test--claude-backend entries)))
    (should (= (length filtered) 2))
    (should (equal (plist-get (car filtered) :type) "user"))
    (should (equal (plist-get (cadr filtered) :type) "assistant"))))

;;;;; Entry helpers

(ert-deftest agent-log-test-find-first-message/user-first ()
  "Finds the first user message."
  (let* ((entries (list (list :type "progress" :cwd "/tmp")
                        (list :type "user" :message (list :role "user"))
                        (list :type "assistant" :message (list :role "assistant"))))
         (result (agent-log--find-first-message entries)))
    (should (equal (plist-get result :type) "user"))))

(ert-deftest agent-log-test-find-first-message/assistant-first ()
  "Finds assistant entry when no user entry precedes it."
  (let* ((entries (list (list :type "progress")
                        (list :type "assistant" :message (list :role "assistant"))))
         (result (agent-log--find-first-message entries)))
    (should (equal (plist-get result :type) "assistant"))))

(ert-deftest agent-log-test-find-first-message/empty ()
  "Returns nil for empty entries."
  (should (null (agent-log--find-first-message nil))))

(ert-deftest agent-log-test-find-progress-entry/found ()
  "Finds progress entry."
  (let* ((entries (list (list :type "user")
                        (list :type "progress" :cwd "/home/user")))
         (result (agent-log--find-progress-entry entries)))
    (should (equal (plist-get result :cwd) "/home/user"))))

(ert-deftest agent-log-test-find-progress-entry/not-found ()
  "Returns nil when no progress entry exists."
  (let ((entries (list (list :type "user"))))
    (should (null (agent-log--find-progress-entry entries)))))

(ert-deftest agent-log-test-find-session-timestamp/first-message ()
  "Uses the first conversation timestamp when present."
  (let ((entries (list (list :type "progress"
                             :timestamp "2023-11-14T11:00:00Z")
                       (list :type "user"
                             :timestamp "2023-11-14T12:00:00Z"))))
    (should (equal (agent-log--find-session-timestamp entries)
                   "2023-11-14T12:00:00Z"))))

(ert-deftest agent-log-test-find-session-timestamp/progress-fallback ()
  "Falls back to the progress timestamp before conversation starts."
  (let ((entries (list (list :type "progress"
                             :timestamp "2023-11-14T11:00:00Z"))))
    (should (equal (agent-log--find-session-timestamp entries)
                   "2023-11-14T11:00:00Z"))))

(ert-deftest agent-log-test-first-user-text/string-content ()
  "Extracts text from string content."
  (let ((entries (list (list :type "user"
                             :message (list :content "Fix the bug")))))
    (should (equal (agent-log--first-user-text agent-log-test--claude-backend entries) "Fix the bug"))))

(ert-deftest agent-log-test-first-user-text/list-content ()
  "Extracts text from list content."
  (let ((entries (list (list :type "user"
                             :message (list :content
                                            (list (list :type "text"
                                                        :text "Hello world")))))))
    (should (equal (agent-log--first-user-text agent-log-test--claude-backend entries) "Hello world"))))

(ert-deftest agent-log-test-first-user-text/skips-system-entries ()
  "Skips system entries to find first genuine user text."
  (let ((entries (list (list :type "user"
                             :message (list :content "<command-name>/foo</command-name>"))
                       (list :type "user"
                             :message (list :content "Real question")))))
    (should (equal (agent-log--first-user-text agent-log-test--claude-backend entries) "Real question"))))

(ert-deftest agent-log-test-first-user-text/no-user-entries ()
  "Returns nil when no user entries exist."
  (let ((entries (list (list :type "assistant"
                             :message (list :content "response")))))
    (should (null (agent-log--first-user-text agent-log-test--claude-backend entries)))))

(ert-deftest agent-log-test-first-user-text/mixed-content-types ()
  "Finds text in content that mixes tool_result and text items."
  (let ((entries (list (list :type "user"
                             :message (list :content
                                            (list (list :type "tool_result"
                                                        :content "result")
                                                  (list :type "text"
                                                        :text "My question")))))))
    (should (equal (agent-log--first-user-text agent-log-test--claude-backend entries) "My question"))))

;;;;; Slugification

(ert-deftest agent-log-test-slugify/normal-text ()
  "Converts normal text to a slug."
  (should (equal (agent-log--slugify "Fix the bug in main.py")
                 "fix-the-bug-in-main-py")))

(ert-deftest agent-log-test-slugify/special-characters ()
  "Replaces special characters with hyphens."
  (should (equal (agent-log--slugify "Hello, World! @#$%")
                 "hello-world")))

(ert-deftest agent-log-test-slugify/consecutive-specials ()
  "Collapses consecutive special characters into single hyphen."
  (should (equal (agent-log--slugify "a---b___c")
                 "a-b-c")))

(ert-deftest agent-log-test-slugify/empty-string ()
  "Returns \"untitled\" for empty string."
  (should (equal (agent-log--slugify "") "untitled")))

(ert-deftest agent-log-test-slugify/nil-input ()
  "Returns \"untitled\" for nil."
  (should (equal (agent-log--slugify nil) "untitled")))

(ert-deftest agent-log-test-slugify/all-special-chars ()
  "Returns \"untitled\" when all chars are special."
  (should (equal (agent-log--slugify "!!!@@@###") "untitled")))

(ert-deftest agent-log-test-slugify/truncation ()
  "Truncates to `agent-log-slug-max-length'."
  (let ((agent-log-slug-max-length 10))
    (should (equal (agent-log--slugify "this is a very long text that should be truncated")
                   "this-is-a-"))))

(ert-deftest agent-log-test-slugify/unicode ()
  "Converts non-ASCII characters to hyphens."
  (should (equal (agent-log--slugify "café résumé")
                 "caf-r-sum")))

(ert-deftest agent-log-test-slugify/leading-trailing-specials ()
  "Strips leading and trailing hyphens."
  (should (equal (agent-log--slugify "  --hello--  ") "hello")))

(ert-deftest agent-log-test-slugify/numbers-preserved ()
  "Preserves numbers in slugs."
  (should (equal (agent-log--slugify "version 2.0.1") "version-2-0-1")))

;;;;; String utilities

(ert-deftest agent-log-test-truncate-string/short-string ()
  "Returns short strings unchanged."
  (should (equal (agent-log--truncate-string "hello" 10) "hello")))

(ert-deftest agent-log-test-truncate-string/exact-length ()
  "Returns string unchanged when exactly at max."
  (should (equal (agent-log--truncate-string "hello" 5) "hello")))

(ert-deftest agent-log-test-truncate-string/long-string ()
  "Truncates long strings with ellipsis."
  (should (equal (agent-log--truncate-string "hello world" 5) "hello…")))

(ert-deftest agent-log-test-truncate-string/empty-string ()
  "Returns empty string unchanged."
  (should (equal (agent-log--truncate-string "" 10) "")))

(ert-deftest agent-log-test-normalize-whitespace/tabs-and-newlines ()
  "Collapses tabs, newlines, and multiple spaces."
  (should (equal (agent-log--normalize-whitespace "hello\n\tworld  foo")
                 "hello world foo")))

(ert-deftest agent-log-test-normalize-whitespace/nil-input ()
  "Handles nil input."
  (should (equal (agent-log--normalize-whitespace nil) "")))

(ert-deftest agent-log-test-normalize-whitespace/leading-trailing ()
  "Trims leading and trailing whitespace."
  (should (equal (agent-log--normalize-whitespace "  hello  ") "hello")))

;;;;; Timestamps

(ert-deftest agent-log-test-format-epoch-ms/valid ()
  "Formats epoch milliseconds to date string."
  (let ((result (agent-log--format-epoch-ms 1700000000000)))
    ;; Should be a date-like string.  Exact value depends on timezone.
    (should (stringp result))
    (should (string-match-p "2023-11-1[45]" result))))

(ert-deftest agent-log-test-format-epoch-ms/non-number ()
  "Returns \"unknown\" for non-numeric input."
  (should (equal (agent-log--format-epoch-ms "not a number") "unknown"))
  (should (equal (agent-log--format-epoch-ms nil) "unknown")))

(ert-deftest agent-log-test-iso-to-epoch-ms/valid ()
  "Converts ISO timestamp to epoch milliseconds."
  (let ((result (agent-log--iso-to-epoch-ms "2023-11-14T12:00:00Z")))
    (should (numberp result))
    ;; Should be approximately 1700000000000 (within a day)
    (should (< (abs (- result 1699963200000)) (* 24 60 60 1000)))))

(ert-deftest agent-log-test-iso-to-epoch-ms/invalid ()
  "Returns nil for non-string inputs."
  (should (null (agent-log--iso-to-epoch-ms 12345))))

(ert-deftest agent-log-test-format-iso-timestamp/valid ()
  "Formats a valid ISO timestamp."
  (let ((result (agent-log--format-iso-timestamp "2023-11-14T12:00:00Z")))
    (should (stringp result))
    (should (string-match-p "2023-11-14" result))))

(ert-deftest agent-log-test-format-iso-timestamp/nil ()
  "Returns \"unknown\" for nil."
  (should (equal (agent-log--format-iso-timestamp nil) "unknown")))

(ert-deftest agent-log-test-format-iso-timestamp/empty ()
  "Returns \"unknown\" for empty string."
  (should (equal (agent-log--format-iso-timestamp "") "unknown")))

(ert-deftest agent-log-test-parse-and-format-iso/valid ()
  "Parses and formats a valid ISO timestamp."
  (let ((result (agent-log--parse-and-format-iso "2023-11-14T12:00:00Z")))
    (should (string-match-p "2023" result))))

(ert-deftest agent-log-test-parse-and-format-iso/invalid-returns-formatted ()
  "Returns a formatted date even for invalid strings (date-to-time is lenient)."
  ;; date-to-time does not error on arbitrary strings in modern Emacs,
  ;; so the result is a formatted date string, not the original input.
  (let ((result (agent-log--parse-and-format-iso "garbage")))
    (should (stringp result))))

;;;;; Short project

(ert-deftest agent-log-test-short-project/full-path ()
  "Extracts basename from full path."
  (should (equal (agent-log--short-project "/home/user/projects/my-app")
                 "my-app")))

(ert-deftest agent-log-test-short-project/trailing-slash ()
  "Handles path with trailing slash."
  (should (equal (agent-log--short-project "/home/user/projects/my-app/")
                 "my-app")))

(ert-deftest agent-log-test-short-project/nil ()
  "Returns \"unknown\" for nil."
  (should (equal (agent-log--short-project nil) "unknown")))

(ert-deftest agent-log-test-short-project/empty ()
  "Returns \"unknown\" for empty string."
  (should (equal (agent-log--short-project "") "unknown")))

(ert-deftest agent-log-test-short-project/simple-name ()
  "Returns simple name as-is."
  (should (equal (agent-log--short-project "my-project") "my-project")))

(ert-deftest agent-log-test-unique-project-names/all-unique ()
  "Uses bare leaf names when every leaf is unique."
  (should (equal (agent-log--unique-project-names
                  '("/home/user/foo" "/home/user/bar"))
                 '(("/home/user/foo" . "foo")
                   ("/home/user/bar" . "bar")))))

(ert-deftest agent-log-test-unique-project-names/one-collision ()
  "Adds one ancestor when leaf names collide."
  (should (equal (agent-log--unique-project-names
                  '("/a/sources/codex" "/a/dotfiles/codex"))
                 '(("/a/sources/codex" . "sources/codex")
                   ("/a/dotfiles/codex" . "dotfiles/codex")))))

(ert-deftest agent-log-test-unique-project-names/deep-collision ()
  "Grows past a shared ancestor until each suffix is unique."
  (should (equal (agent-log--unique-project-names
                  '("/p/8.1.0-dev/elpaca/sources/codex"
                    "/p/8.3.0-dev/elpaca/sources/codex"))
                 '(("/p/8.1.0-dev/elpaca/sources/codex"
                    . "8.1.0-dev/elpaca/sources/codex")
                   ("/p/8.3.0-dev/elpaca/sources/codex"
                    . "8.3.0-dev/elpaca/sources/codex")))))

(ert-deftest agent-log-test-unique-project-names/no-duplicate-labels ()
  "Never emits the same display name for two distinct paths."
  (let* ((paths '("/private/tmp/codex-app-server-e2e"
                  "/private/tmp/codex-app-server-e2e-2"
                  "/p/8.1.0-dev/elpaca/sources/codex"
                  "/u/My Drive/dotfiles/codex"
                  "/p/8.3.0-dev/elpaca/sources/codex"))
         (names (mapcar #'cdr (agent-log--unique-project-names paths))))
    (should (= (length names) (length (delete-dups (copy-sequence names)))))))

(ert-deftest agent-log-test-unique-project-names/preserves-spaces ()
  "Keeps directory components that contain spaces intact."
  (should (equal (agent-log--unique-project-names '("/u/My Drive/dotfiles/codex"))
                 '(("/u/My Drive/dotfiles/codex" . "codex")))))

;;;;; Encode project path

(ert-deftest agent-log-test-encode-project-path/slashes-and-dots ()
  "Replaces slashes and dots with hyphens."
  (let ((result (agent-log-claude--encode-project-path "/home/user/my.project")))
    (should (not (string-match-p "[/.]" result)))
    (should (string-match-p "-home-user-my-project" result))))

(ert-deftest agent-log-test-claude-find-encoded-project/spaces ()
  "Finds an existing project from Claude's encoded directory name."
  (agent-log-test--with-temp-dir
    (let* ((project-dir (expand-file-name "My Drive/repos/ta65"
                                          agent-log-test--dir))
           (encoded (agent-log-claude--encode-project-path project-dir)))
      (make-directory project-dir t)
      (should (equal (agent-log-claude--find-encoded-project-below
                      agent-log-test--dir encoded 6)
                     (file-name-as-directory project-dir))))))

(ert-deftest agent-log-test-claude-session-project-directory/source-fallback ()
  "Uses the source JSONL projects directory when history has a stale path."
  (agent-log-test--with-temp-dir
    (let* ((project-dir (expand-file-name "My Drive/repos/ta65"
                                          agent-log-test--dir))
           (encoded (agent-log-claude--encode-project-path project-dir))
           (jsonl-path (agent-log-test--write-file
                        (format ".claude/projects/%s/s1.jsonl" encoded)
                        ""))
           (history-path (agent-log-test--write-file
                          ".claude/history.jsonl"
                          "{\"sessionId\":\"s1\",\"project\":\"/missing\"}\n"))
           (agent-log-directory (file-name-directory history-path))
           (agent-log--source-file jsonl-path)
           (agent-log--session-project nil))
      (make-directory project-dir t)
      (cl-letf (((symbol-function 'agent-log-claude--find-existing-encoded-project)
                 (lambda (actual-encoded)
                   (and (equal actual-encoded encoded)
                        project-dir))))
        (should (equal (agent-log-claude--session-project-directory "s1")
                       (file-name-as-directory project-dir)))))))

(ert-deftest agent-log-test-encode-project-path/any-other-character ()
  "Encodes every non-alphanumeric character, as Claude Code does."
  (should (equal (agent-log-claude--encode-project-path "/home/my_user/a+b c.d")
                 "-home-my-user-a-b-c-d")))

(defmacro agent-log-test--with-resumable-session (&rest body)
  "Run BODY in a store where `session' lives in the folder of existing `own'.
`other' is another existing directory, for the caller's buffer to name."
  (declare (indent 0) (debug t))
  `(agent-log-test--with-temp-dir
     (let* ((own (expand-file-name "own_project" agent-log-test--dir))
            (other (expand-file-name "other" agent-log-test--dir))
            (store (expand-file-name ".claude" agent-log-test--dir))
            (agent-log-directory store)
            (session "aaaaaaaa-0000-4000-8000-000000000001")
            (encoded (agent-log-claude--encode-project-path own))
            (agent-log-claude--scan-cache (make-hash-table :test #'equal))
            (agent-log-claude--history-cache nil)
            (transcript (agent-log-test--write-file
                         (format ".claude/projects/%s/%s.jsonl" encoded session)
                         "")))
       (make-directory own t)
       (make-directory other t)
       (cl-letf (((symbol-function 'agent-log-claude--find-existing-encoded-project)
                  (lambda (name) (and (equal name encoded) own))))
         ,@body))))

(ert-deftest agent-log-test-claude-session-project-directory/ignores-caller-project ()
  "A buffer-local project from another session does not divert a resume."
  (agent-log-test--with-resumable-session
    (let ((agent-log--session-project other)
          (agent-log--source-file nil))
      (should (equal (agent-log-claude--session-project-directory session)
                     (file-name-as-directory own))))))

(ert-deftest agent-log-test-claude-session-project-directory/ignores-other-source ()
  "The buffer's source file counts only if it is the session's own."
  (agent-log-test--with-resumable-session
    (let* ((other-file (agent-log-test--write-file
                        (format ".claude/projects/%s/bbbb.jsonl"
                                (agent-log-claude--encode-project-path other))
                        ""))
           (agent-log--session-project nil)
           (agent-log--source-file other-file))
      (should (equal (agent-log-claude--session-project-directory session)
                     (file-name-as-directory own))))))

(ert-deftest agent-log-test-claude-session-project-directory/uses-own-source ()
  "The session's own source file is used even with a stale buffer project."
  (agent-log-test--with-resumable-session
    (let ((agent-log--session-project other)
          (agent-log--source-file transcript)
          (agent-log-directory (expand-file-name "no-store" agent-log-test--dir)))
      (should (equal (agent-log-claude--session-project-directory session)
                     (file-name-as-directory own))))))

(ert-deftest agent-log-test-claude-session-project-directory/caller-project-fallback ()
  "With no transcript for the session, the buffer's project is the fallback."
  (agent-log-test--with-resumable-session
    (let ((agent-log--session-project other)
          (agent-log--source-file nil))
      (should (equal (agent-log-claude--session-project-directory "no-such-session")
                     (file-name-as-directory other))))))

(ert-deftest agent-log-test-claude-session-project-directory/prefers-recorded-look-alike ()
  "The transcript's recorded directory resolves an ambiguous folder name."
  (agent-log-test--with-temp-dir
    (let* ((recorded (expand-file-name "foo/bar" agent-log-test--dir))
           (look-alike (expand-file-name "foo-bar" agent-log-test--dir))
           (agent-log-directory (expand-file-name ".claude" agent-log-test--dir))
           (agent-log-claude--scan-cache (make-hash-table :test #'equal))
           (agent-log--session-project nil)
           (agent-log--source-file nil)
           (session "aaaaaaaa-0000-4000-8000-000000000001"))
      (make-directory recorded t)
      (make-directory look-alike t)
      (agent-log-test--write-file
       (format ".claude/projects/%s/%s.jsonl"
               (agent-log-claude--encode-project-path recorded) session)
       (concat (agent-log-test--transcript-line
                recorded "2026-01-01T00:00:00.000Z" "x")
               "\n"))
      (cl-letf (((symbol-function 'agent-log-claude--find-existing-encoded-project)
                 (lambda (_encoded) look-alike)))
        (should (equal (agent-log-claude--session-project-directory session)
                       (file-name-as-directory recorded)))))))

(ert-deftest agent-log-test-claude-session-project-directory/finds-lossy-folder-by-walk ()
  "A transcript without a usable recorded directory still resolves by walking."
  (agent-log-test--with-temp-dir
    (let* ((own (expand-file-name "my_project" agent-log-test--dir))
           (encoded (agent-log-claude--encode-project-path own)))
      (make-directory own t)
      (should (equal (agent-log-claude--find-encoded-project-below
                      agent-log-test--dir encoded 12)
                     (file-name-as-directory own))))))

(ert-deftest agent-log-test-metadata-from-file/claude-history-project-fallback ()
  "Uses Claude history when the JSONL lacks progress CWD metadata."
  (agent-log-test--with-temp-dir
    (let* ((agent-log-directory agent-log-test--dir)
           (projects-dir (expand-file-name
                          "projects/-Users-me-project" agent-log-test--dir))
           (jsonl-path (expand-file-name "s1.jsonl" projects-dir))
           (history-path (expand-file-name "history.jsonl" agent-log-test--dir)))
      (make-directory projects-dir t)
      (with-temp-file jsonl-path
        (insert "{\"type\":\"user\",\"timestamp\":\"2026-06-04T10:21:52Z\",\"message\":{\"role\":\"user\",\"content\":\"Hello project\"}}\n"))
      (with-temp-file history-path
        (insert "{\"sessionId\":\"s1\",\"project\":\"/Users/me/project\",\"timestamp\":1780568512124,\"display\":\"Hello from history\"}\n"))
      (let ((metadata (agent-log--metadata-from-file
                       jsonl-path agent-log-test--claude-backend)))
        (should (equal (plist-get metadata :project)
                       "/Users/me/project"))
        (should (equal (plist-get metadata :display)
                       "Hello project"))
        (should (numberp (plist-get metadata :timestamp)))))))

(defmacro agent-log-test--with-codex-without-timeout (bindings &rest body)
  "Run BODY with BINDINGS and a stale Codex home where repair cannot start.
BINDINGS may use `backend', `home' and `repairs', which BODY can also read."
  (declare (indent 1) (debug t))
  `(agent-log-test--with-temp-dir
     (let* ((home (file-name-as-directory agent-log-test--dir))
            (backend (agent-log--make-codex :name "Codex" :key 'codex
                                            :directory home))
            (repairs (make-hash-table :test #'equal))
            (agent-log-codex--catalog-repairs repairs)
            ,@bindings)
       (cl-letf (((symbol-function 'agent-log-codex--effective-home)
                  (lambda (_backend) home))
                 ((symbol-function 'agent-log-codex--newest-rollout-id)
                  (lambda (_home) "newest"))
                 ((symbol-function 'executable-find) (lambda (_name) nil))
                 ((symbol-function 'agent-log--active-backend-instances)
                  (lambda () (list backend))))
         ,@body))))

(ert-deftest agent-log-test-codex-missing-timeout/browser-shows-failure ()
  "A repair that cannot start is shown in the browser, not called initializing."
  (agent-log-test--with-codex-without-timeout ((messages nil)
                                               (prompts nil))
    (cl-letf (((symbol-function 'message)
               (lambda (format-string &rest args)
                 (push (apply #'format format-string args) messages)))
              ((symbol-function 'agent-log--completing-read)
               (lambda (prompt _collection)
                 (push prompt prompts)
                 (throw 'chose nil)))
              ((symbol-function 'agent-log--maybe-start-auto-summary-sweep-for-sessions)
               #'ignore))
      (should-not (agent-log--read-sessions backend))
      (catch 'chose (agent-log--browse-flat nil))
      (catch 'chose (agent-log--browse-grouped nil))
      (should (= (length prompts) 2))
      (dolist (prompt prompts)
        (should (string-match-p "Codex sessions may be missing" prompt))
        (should (string-match-p "needs timeout or gtimeout" prompt)))
      (should-not (seq-some (lambda (text)
                              (string-match-p "initializing" text))
                            messages)))))

(ert-deftest agent-log-test-codex-missing-timeout/notice-clears-after-repair ()
  "The browser notice goes away once a repair has started successfully."
  (agent-log-test--with-codex-without-timeout ()
    (agent-log--read-sessions backend)
    (should (agent-log--backend-browser-notice backend))
    (puthash home (list :rollout "newest" :started (float-time)) repairs)
    (should-not (agent-log--backend-browser-notice backend))
    (should (equal (agent-log--browser-prompt "Session: ") "Session: "))))

(ert-deftest agent-log-test-codex-catalog-repair-failure/browser-shows-failure ()
  "A repair that starts and then fails is reported in the browser too."
  (agent-log-test--with-codex-without-timeout ()
    (let ((process (make-process :name "agent-log-test-repair"
                                 :command '("true") :noquery t)))
      (unwind-protect
          (progn
            (process-put process 'repair-active t)
            (process-put process 'repair-home home)
            (puthash home (list :process process) repairs)
            (agent-log-codex--finish-catalog-repair process "exited abnormally")
            (should (string-match-p
                     "catalog repair failed: exited abnormally"
                     (agent-log--backend-browser-notice backend))))
        (when (process-live-p process)
          (delete-process process))))))

;;;;; Claude session listing

(defconst agent-log-test--uuid-a "aaaaaaaa-0000-4000-8000-000000000001")
(defconst agent-log-test--uuid-b "bbbbbbbb-0000-4000-8000-000000000002")
(defconst agent-log-test--uuid-c "cccccccc-0000-4000-8000-000000000003")

(defmacro agent-log-test--with-claude-store (&rest body)
  "Run BODY with `backend' and `store' bound to a temporary Claude store.
The scan and history caches start empty and are restored afterwards."
  (declare (indent 0) (debug t))
  `(agent-log-test--with-temp-dir
     (let* ((store (file-name-as-directory
                    (expand-file-name ".claude" agent-log-test--dir)))
            (agent-log-directory store)
            (agent-log-rendered-directory
             (expand-file-name "rendered" agent-log-test--dir))
            (backend (agent-log--make-claude :name "Claude Code"
                                             :key 'claude-code
                                             :directory store))
            (agent-log-claude--scan-cache (make-hash-table :test #'equal))
            (agent-log-claude--history-cache nil))
       (make-directory store t)
       ,@body)))

(defun agent-log-test--transcript-line (cwd timestamp text &rest extra)
  "Return a transcript user line in CWD at TIMESTAMP saying TEXT.
EXTRA is a plist of further top-level fields."
  (json-serialize
   (append (list :parentUuid :null :type "user" :cwd cwd
                 :timestamp timestamp
                 :message (list :role "user" :content text))
           extra)))

(defun agent-log-test--write-transcript (folder session-id &rest lines)
  "Write LINES as SESSION-ID's transcript in the store's FOLDER."
  (let ((coding-system-for-write 'utf-8-unix))
    (agent-log-test--write-file
     (format ".claude/projects/%s/%s.jsonl" folder session-id)
     (concat (string-join lines "\n") "\n"))))

(defun agent-log-test--write-history (&rest entries)
  "Write ENTRIES, plists, as the store's history file."
  (let ((coding-system-for-write 'utf-8-unix))
    (agent-log-test--write-file
     ".claude/history.jsonl"
     (mapconcat (lambda (entry) (concat (json-serialize entry) "\n"))
                entries ""))))

(defun agent-log-test--listed-ids (backend)
  "Return the session ids BACKEND lists."
  (mapcar #'car (agent-log--read-sessions backend)))

(ert-deftest agent-log-test-claude-read-sessions/lists-sessions-absent-from-history ()
  "A Desktop transcript appears without a history entry, using its own text."
  (agent-log-test--with-claude-store
    (agent-log-test--write-transcript
     "-p-desktop" agent-log-test--uuid-a
     (agent-log-test--transcript-line
      "/p/desktop" "2026-01-02T03:04:05.000Z" "Hello from Desktop"
      :entrypoint "claude-desktop"))
    (let* ((sessions (agent-log--read-sessions backend))
           (session (assoc agent-log-test--uuid-a sessions)))
      (should (= (length sessions) 1))
      (should (equal (plist-get (cdr session) :display) "Hello from Desktop"))
      (should (equal (plist-get (cdr session) :project) "/p/desktop"))
      (should (= (plist-get (cdr session) :timestamp)
                 (agent-log--iso-to-epoch-ms "2026-01-02T03:04:05.000Z"))))))

(ert-deftest agent-log-test-claude-read-sessions/history-only-supplies-display ()
  "History gives display text; membership and dates come from the transcript."
  (agent-log-test--with-claude-store
    (agent-log-test--write-transcript
     "-p-cli" agent-log-test--uuid-a
     (agent-log-test--transcript-line
      "/p/cli" "2026-01-01T00:00:00.000Z" "first prompt")
     (agent-log-test--transcript-line
      "/p/cli" "2026-01-05T00:00:00.000Z" "later prompt"))
    (agent-log-test--write-history
     (list :sessionId agent-log-test--uuid-a :project "/p/cli"
           :timestamp 1 :display "first prompt")
     (list :sessionId agent-log-test--uuid-a :project "/p/cli"
           :timestamp 2 :display "later prompt")
     (list :sessionId agent-log-test--uuid-b :project "/p/gone"
           :timestamp 3 :display "no transcript left"))
    (let* ((sessions (agent-log--read-sessions backend))
           (metadata (cdr (assoc agent-log-test--uuid-a sessions))))
      (should (equal (mapcar #'car sessions) (list agent-log-test--uuid-a)))
      (should (equal (plist-get metadata :display) "later prompt"))
      (should (= (plist-get metadata :timestamp)
                 (agent-log--iso-to-epoch-ms "2026-01-01T00:00:00.000Z")))
      (should (= (plist-get metadata :updated-timestamp)
                 (agent-log--iso-to-epoch-ms "2026-01-05T00:00:00.000Z"))))))

(ert-deftest agent-log-test-claude-read-sessions/title-rewrite-is-not-activity ()
  "A record without a timestamp, such as a title, does not count as activity."
  (agent-log-test--with-claude-store
    (let ((file (agent-log-test--write-transcript
                 "-p" agent-log-test--uuid-a
                 (agent-log-test--transcript-line
                  "/p" "2026-01-01T00:00:00.000Z" "prompt"))))
      (agent-log-claude--append-custom-title
       file agent-log-test--uuid-a "A title" (make-hash-table :test #'equal))
      (should (= (plist-get (cdar (agent-log--read-sessions backend))
                            :updated-timestamp)
                 (agent-log--iso-to-epoch-ms "2026-01-01T00:00:00.000Z"))))))

;; `write-region' encodes a string with the current buffer's coding system,
;; and `json-serialize' returns UTF-8 bytes.
(ert-deftest agent-log-test-claude-append-custom-title/writes-utf-8-bytes ()
  "A title outside ASCII is appended as UTF-8 whatever the buffer's coding."
  (agent-log-test--with-claude-store
    (let ((file (agent-log-test--write-transcript
                 "-p" agent-log-test--uuid-a
                 (agent-log-test--transcript-line
                  "/p" "2026-01-01T00:00:00.000Z" "prompt"))))
      (with-temp-buffer
        (setq buffer-file-coding-system 'iso-latin-1)
        (agent-log-claude--append-custom-title
         file agent-log-test--uuid-a "‘x’ café" (make-hash-table :test #'equal)))
      (should (equal (with-temp-buffer
                       (let ((coding-system-for-read 'utf-8))
                         (insert-file-contents file))
                       (goto-char (point-max))
                       (forward-line -1)
                       (gethash "customTitle" (json-parse-buffer)))
                     "‘x’ café")))))

(ert-deftest agent-log-test-claude-append-custom-title/keeps-render-current ()
  "The index moves past the title only for a render that held the whole log."
  (dolist (behind '(0 3))
    (agent-log-test--with-temp-dir
      (let* ((log (agent-log-test--write-file "log.jsonl" "{\"type\":\"user\"}\n"))
             (size (file-attribute-size (file-attributes log)))
             (index (make-hash-table :test #'equal)))
        (puthash "s" (list :file "s.md" :jsonl-size (- size behind)
                           :jsonl-turn 0)
                 index)
        (agent-log-claude--append-custom-title log "s" "Café" index)
        (should (equal (gethash "s" index)
                       (list :file "s.md"
                             :jsonl-size
                             (if (= behind 0)
                                 (file-attribute-size (file-attributes log))
                               (- size behind))
                             :jsonl-turn 0 :custom-title t)))))))

(ert-deftest agent-log-test-claude-read-sessions/applies-resume-filters ()
  "Each transcript `claude --resume' leaves out stays out of the list."
  (agent-log-test--with-claude-store
    (let ((time "2026-01-01T00:00:00.000Z")
          (counter 0))
      (cl-flet ((hidden (&rest lines)
                  (apply #'agent-log-test--write-transcript "-p"
                         (format "dddddddd-0000-4000-8000-%012d"
                                 (cl-incf counter))
                         lines)))
        (dolist (entrypoint '("sdk-cli" "sdk-ts" "sdk-py"))
          (hidden (agent-log-test--transcript-line
                   "/p" time "x" :entrypoint entrypoint)))
        (hidden (agent-log-test--transcript-line "/p" time "x" :isSidechain t))
        (hidden (agent-log-test--transcript-line "/p" time "x" :teamName "team"))
        (hidden (agent-log-test--transcript-line
                 "/p" time "x" :sessionKind "daemon"))
        (hidden (agent-log-test--transcript-line
                 "/p" time "x" :sessionKind "daemon-worker"))
        (hidden (agent-log-test--transcript-line
                 "/p" time "<command-name>/loop</command-name> 5m check"))
        (hidden "{\"type\":\"file-history-snapshot\",\"messageId\":\"m\"}"))
      (agent-log-test--write-transcript
       "-p" "not-a-session-id"
       (agent-log-test--transcript-line "/p" time "x"))
      (agent-log-test--write-transcript
       "-p" agent-log-test--uuid-a
       (agent-log-test--transcript-line "/p" time "cli"
                                        :entrypoint "cli" :sessionKind "bg"))
      (agent-log-test--write-transcript
       "-p" agent-log-test--uuid-b
       (agent-log-test--transcript-line "/p" time "successor"))
      (should (equal (sort (agent-log-test--listed-ids backend) #'string<)
                     (list agent-log-test--uuid-a agent-log-test--uuid-b))))))

(ert-deftest agent-log-test-claude-read-sessions/keeps-continued-sessions ()
  "A session continued in the background stays listed beside its successor."
  (agent-log-test--with-claude-store
    (let ((time "2026-01-01T00:00:00.000Z"))
      (agent-log-test--write-transcript
       "-p" agent-log-test--uuid-a
       (agent-log-test--transcript-line "/p" time "x")
       (json-serialize (list :type "continued-in" :timestamp time
                             :continuedInSessionId agent-log-test--uuid-b)))
      (agent-log-test--write-transcript
       "-p" agent-log-test--uuid-b
       (agent-log-test--transcript-line "/p" time "successor"))
      (should (equal (sort (agent-log-test--listed-ids backend) #'string<)
                     (list agent-log-test--uuid-a agent-log-test--uuid-b))))))

(ert-deftest agent-log-test-claude-read-sessions/agent-sdk-past-the-probe ()
  "An SDK entrypoint found only in the tail still hides the session."
  (agent-log-test--with-claude-store
    (let ((time "2026-01-01T00:00:00.000Z")
          (padding (json-serialize
                    (list :type "attachment"
                          :content (make-string 70000 ?x)))))
      (agent-log-test--write-transcript
       "-p" agent-log-test--uuid-a
       padding padding
       (agent-log-test--transcript-line "/p" time "x" :entrypoint "sdk-cli"))
      (should-not (agent-log-test--listed-ids backend)))))

(ert-deftest agent-log-test-claude-scan/reads-only-bounded-windows ()
  "A large transcript is read in windows, and a late first prompt is found."
  (agent-log-test--with-claude-store
    (let* ((padding (json-serialize
                     (list :type "attachment"
                           :content (make-string 70000 ?x))))
           (file (apply #'agent-log-test--write-transcript
                        "-p" agent-log-test--uuid-a
                        (append
                         (list padding
                               (agent-log-test--transcript-line
                                "/p" "2026-01-01T00:00:00.000Z" "late prompt"))
                         (make-list 40 padding))))
           (read-bytes 0)
           (orig (symbol-function 'agent-log-claude--read-window)))
      (should (> (file-attribute-size (file-attributes file))
                 agent-log--metadata-head-bytes))
      (cl-letf (((symbol-function 'agent-log-claude--read-window)
                 (lambda (file beg end)
                   (cl-incf read-bytes (- end beg))
                   (funcall orig file beg end))))
        (let ((metadata (cdar (agent-log--read-sessions backend))))
          (should (equal (plist-get metadata :display) "late prompt"))
          (should (equal (plist-get metadata :project) "/p"))))
      (should (<= read-bytes
                  (+ agent-log-claude--probe-bytes
                     (* 2 agent-log-claude--resume-window-bytes)
                     agent-log--metadata-head-bytes))))))

(ert-deftest agent-log-test-claude-scan/rereads-only-changed-files ()
  "An unchanged transcript is not read again; a changed one is."
  (agent-log-test--with-claude-store
    (let* ((time "2026-01-01T00:00:00.000Z")
           (file (agent-log-test--write-transcript
                  "-p" agent-log-test--uuid-a
                  (agent-log-test--transcript-line "/p" time "x")))
           (reads 0)
           (orig (symbol-function 'agent-log-claude--read-window)))
      (cl-letf (((symbol-function 'agent-log-claude--read-window)
                 (lambda (&rest args)
                   (cl-incf reads)
                   (apply orig args))))
        (agent-log--read-sessions backend)
        (should (> reads 0))
        (setq reads 0)
        (agent-log--read-sessions backend)
        (should (= reads 0))
        (write-region (concat (agent-log-test--transcript-line
                               "/p" "2026-02-01T00:00:00.000Z" "more")
                              "\n")
                      nil file t 'quiet)
        (should (= (plist-get (cdar (agent-log--read-sessions backend))
                              :updated-timestamp)
                   (agent-log--iso-to-epoch-ms "2026-02-01T00:00:00.000Z")))
        (should (> reads 0))))))

(ert-deftest agent-log-test-claude-scan-cache/survives-a-restart ()
  "Saved scans satisfy the next session without reading transcripts."
  (agent-log-test--with-claude-store
    (let ((agent-log-claude--scan-cache-dirty nil)
          (agent-log-claude--scan-cache-saved-at 0))
      (agent-log-test--write-transcript
       "-p" agent-log-test--uuid-a
       (agent-log-test--transcript-line
        "/p" "2026-01-01T00:00:00.000Z" "héllo"))
      (let ((before (agent-log--read-sessions backend)))
        (should agent-log-claude--scan-cache-dirty)
        (agent-log-claude--write-scan-cache-file)
        (should-not agent-log-claude--scan-cache-dirty)
        (clrhash agent-log-claude--scan-cache)
        (agent-log-claude--read-scan-cache-file)
        (cl-letf (((symbol-function 'agent-log-claude--read-window)
                   (lambda (&rest _) (error "Transcript was read again"))))
          (should (equal (plist-get (cdar (agent-log--read-sessions backend))
                                    :display)
                         (plist-get (cdar before) :display))))
        (should (equal (plist-get (cdar before) :display) "héllo"))))))

(ert-deftest agent-log-test-claude-scan-cache/ignores-bad-files ()
  "A corrupt or foreign saved file leaves the cache empty without an error."
  (agent-log-test--with-claude-store
    (dolist (content '("not (closed" "(0 (\"x\" 1 2))"))
      (make-directory agent-log-rendered-directory t)
      (with-temp-file (agent-log-claude--scan-cache-file)
        (insert content))
      (cl-letf (((symbol-function 'message) #'ignore))
        (agent-log-claude--read-scan-cache-file))
      (should (zerop (hash-table-count agent-log-claude--scan-cache))))))

(ert-deftest agent-log-test-claude-read-sessions/tolerates-missing-history ()
  "A store without a history file still lists its transcripts."
  (agent-log-test--with-claude-store
    (agent-log-test--write-transcript
     "-p" agent-log-test--uuid-a
     (agent-log-test--transcript-line "/p" "2026-01-01T00:00:00.000Z" "x"))
    (should (equal (agent-log-test--listed-ids backend)
                   (list agent-log-test--uuid-a)))))

(ert-deftest agent-log-test-claude-history/parses-only-appended-lines ()
  "Appended history merges in, and a torn last line waits for its newline."
  (agent-log-test--with-claude-store
    (let ((file (agent-log-test--write-history
                 (list :sessionId "s1" :project "/first" :timestamp 1
                       :display "héllo"))))
      (should (equal (plist-get (gethash "s1" (agent-log-claude--history-records
                                               store))
                                :last-display)
                     "héllo"))
      (write-region "{\"sessionId\":\"s1\",\"project\":\"/second\",\"display\":\"tw"
                    nil file t 'quiet)
      (should (equal (plist-get (gethash "s1" (agent-log-claude--history-records
                                               store))
                                :last-display)
                     "héllo"))
      (write-region "o\"}\n" nil file t 'quiet)
      (let ((record (gethash "s1" (agent-log-claude--history-records store))))
        (should (equal (plist-get record :last-display) "two"))
        (should (equal (plist-get record :display) "héllo"))
        (should (equal (plist-get record :project) "/first"))))))

(ert-deftest agent-log-test-claude-history/rereads-a-replaced-file ()
  "A history file that shrank is read again from the start."
  (agent-log-test--with-claude-store
    (agent-log-test--write-history
     (list :sessionId "old" :display "a long enough first history entry"))
    (agent-log-claude--history-records store)
    (agent-log-test--write-history (list :sessionId "new" :display "b"))
    (let ((records (agent-log-claude--history-records store)))
      (should (gethash "new" records))
      (should-not (gethash "old" records)))))

(ert-deftest agent-log-test-metadata-from-file/claude-without-history ()
  "A transcript without history or progress metadata still has its project."
  (agent-log-test--with-claude-store
    (let* ((file (agent-log-test--write-transcript
                  "-p" agent-log-test--uuid-a
                  (agent-log-test--transcript-line
                   "/p/desktop" "2026-01-01T00:00:00.000Z" "Hello")))
           (metadata (agent-log--metadata-from-file
                      file agent-log-test--claude-backend)))
      (should (equal (plist-get metadata :project) "/p/desktop"))
      (should (equal (plist-get metadata :display) "Hello")))))

;;;;;; Project attribution

(defun agent-log-test--project-dir (name)
  "Create and return directory NAME under the test directory, without a slash."
  (let ((dir (expand-file-name name agent-log-test--dir)))
    (make-directory dir t)
    dir))

(defun agent-log-test--session-project (backend session-id)
  "Return the :project BACKEND lists for SESSION-ID."
  (plist-get (cdr (assoc session-id (agent-log--read-sessions backend)))
             :project))

(ert-deftest agent-log-test-claude-project/newer-session-does-not-relabel ()
  "A newer session with another CWD in the folder leaves older sessions alone."
  (agent-log-test--with-claude-store
    (let ((one (agent-log-test--project-dir "one"))
          (two (agent-log-test--project-dir "two")))
      (agent-log-test--write-transcript
       "-folder" agent-log-test--uuid-a
       (agent-log-test--transcript-line one "2026-01-01T00:00:00.000Z" "old"))
      (agent-log-test--write-transcript
       "-folder" agent-log-test--uuid-b
       (agent-log-test--transcript-line two "2026-02-01T00:00:00.000Z" "new"))
      (should (equal (agent-log-test--session-project
                      backend agent-log-test--uuid-a)
                     one))
      (should (equal (agent-log-test--session-project
                      backend agent-log-test--uuid-b)
                     two))
      (should (equal (sort (mapcar #'car
                                   (agent-log--group-by-project
                                    (agent-log--read-sessions backend)))
                           #'string<)
                     '("one" "two"))))))

(ert-deftest agent-log-test-claude-project/resume-elsewhere-keeps-first-project ()
  "A session later continued from another directory stays in its first project."
  (agent-log-test--with-claude-store
    (let ((one (agent-log-test--project-dir "one"))
          (two (agent-log-test--project-dir "two")))
      (agent-log-test--write-transcript
       "-folder" agent-log-test--uuid-a
       (agent-log-test--transcript-line one "2026-01-01T00:00:00.000Z" "first")
       (agent-log-test--transcript-line two "2026-02-01T00:00:00.000Z" "later"))
      (agent-log-test--write-history
       (list :sessionId agent-log-test--uuid-a :project one :timestamp 1
             :display "first")
       (list :sessionId agent-log-test--uuid-a :project two :timestamp 2
             :display "later"))
      (should (equal (agent-log-test--session-project
                      backend agent-log-test--uuid-a)
                     one)))))

(ert-deftest agent-log-test-claude-project/follows-a-rename ()
  "A session whose recorded path is gone takes the folder's newest CWD."
  (agent-log-test--with-claude-store
    (let ((renamed (agent-log-test--project-dir "renamed"))
          (gone (expand-file-name "gone" agent-log-test--dir)))
      (agent-log-test--write-transcript
       "-folder" agent-log-test--uuid-a
       (agent-log-test--transcript-line gone "2026-01-01T00:00:00.000Z" "old"))
      (agent-log-test--write-transcript
       "-folder" agent-log-test--uuid-b
       (agent-log-test--transcript-line
        renamed "2026-02-01T00:00:00.000Z" "new"))
      (should (equal (agent-log-test--session-project
                      backend agent-log-test--uuid-a)
                     renamed)))))

(ert-deftest agent-log-test-claude-project/rename-seen-in-a-resumed-session ()
  "A session resumed after the rename supplies its own newest CWD."
  (agent-log-test--with-claude-store
    (let ((renamed (agent-log-test--project-dir "renamed"))
          (gone (expand-file-name "gone" agent-log-test--dir)))
      (agent-log-test--write-transcript
       "-folder" agent-log-test--uuid-a
       (agent-log-test--transcript-line gone "2026-01-01T00:00:00.000Z" "old")
       (agent-log-test--transcript-line
        renamed "2026-02-01T00:00:00.000Z" "after the rename"))
      (should (equal (agent-log-test--session-project
                      backend agent-log-test--uuid-a)
                     renamed)))))

(ert-deftest agent-log-test-claude-project/missing-path-with-nothing-newer ()
  "A recorded path that is gone is kept when the folder offers nothing else."
  (agent-log-test--with-claude-store
    (let ((gone (expand-file-name "gone" agent-log-test--dir)))
      (agent-log-test--write-transcript
       "-folder" agent-log-test--uuid-a
       (agent-log-test--transcript-line gone "2026-01-01T00:00:00.000Z" "old"))
      (should (equal (agent-log-test--session-project
                      backend agent-log-test--uuid-a)
                     gone)))))

(ert-deftest agent-log-test-claude-project/history-fills-a-transcript-without-cwd ()
  "The first history entry names the project of a transcript without a CWD."
  (agent-log-test--with-claude-store
    (let ((one (agent-log-test--project-dir "one")))
      (agent-log-test--write-transcript
       "-folder" agent-log-test--uuid-a
       "{\"parentUuid\":null,\"type\":\"user\",\"timestamp\":\"2026-01-01T00:00:00Z\",\"message\":{\"role\":\"user\",\"content\":\"hi\"}}")
      (agent-log-test--write-history
       (list :sessionId agent-log-test--uuid-a :project one :timestamp 1
             :display "first")
       (list :sessionId agent-log-test--uuid-a :project "/elsewhere" :timestamp 2
             :display "later"))
      (should (equal (agent-log-test--session-project
                      backend agent-log-test--uuid-a)
                     one)))))

;;;;; Index management

(ert-deftest agent-log-test-read-index/missing-file ()
  "Returns empty hash table when index file doesn't exist."
  (agent-log-test--with-temp-dir
    (let ((agent-log-rendered-directory agent-log-test--dir))
      (let ((result (agent-log--read-index)))
        (should (hash-table-p result))
        (should (= (hash-table-count result) 0))))))

(ert-deftest agent-log-test-read-index/corrupt-file ()
  "Returns empty hash table on corrupt file."
  (agent-log-test--with-temp-dir
    (let ((agent-log-rendered-directory agent-log-test--dir))
      (agent-log-test--write-file "_index.el" "not a hash table")
      (let ((result (agent-log--read-index)))
        (should (hash-table-p result))
        (should (= (hash-table-count result) 0))))))

(ert-deftest agent-log-test-write-and-read-index/roundtrip ()
  "Write then read produces the same data."
  (agent-log-test--with-temp-dir
    (let ((agent-log-rendered-directory agent-log-test--dir)
          (index (make-hash-table :test #'equal)))
      (puthash "session-1" (list :file "/tmp/a.md" :jsonl-size 100) index)
      (puthash "session-2" (list :file "/tmp/b.md" :jsonl-size 200) index)
      (agent-log--write-index index)
      (let ((loaded (agent-log--read-index)))
        (should (hash-table-p loaded))
        (should (= (hash-table-count loaded) 2))
        (should (equal (plist-get (gethash "session-1" loaded) :file) "/tmp/a.md"))
        (should (equal (plist-get (gethash "session-2" loaded) :jsonl-size) 200))))))

;;;;; Session one-liners

(defun agent-log-test--write-oneline-index (entries)
  "Write ENTRIES, an alist of (SESSION-ID . ONELINE), as the index."
  (let ((index (make-hash-table :test #'equal)))
    (dolist (entry entries)
      (puthash (car entry) (list :summary-oneline (cdr entry)) index))
    (agent-log--write-index index)))

(ert-deftest agent-log-test-session-oneline/returns-stored-summary ()
  "Return the stored one-line summary for a session id."
  (agent-log-test--with-temp-dir
    (let ((agent-log-rendered-directory agent-log-test--dir)
          (agent-log--session-oneline-cache nil)
          (agent-log--session-oneline-cache-state nil))
      (agent-log-test--write-oneline-index '(("s1" . "Fix the parser")))
      (should (agent-log-refresh-session-onelines))
      (should (equal (agent-log-session-oneline "s1") "Fix the parser")))))

(ert-deftest agent-log-test-session-oneline/unknown-session-is-nil ()
  "Return nil for a session the index has never seen."
  (agent-log-test--with-temp-dir
    (let ((agent-log-rendered-directory agent-log-test--dir)
          (agent-log--session-oneline-cache nil)
          (agent-log--session-oneline-cache-state nil))
      (agent-log-test--write-oneline-index '(("s1" . "Fix the parser")))
      (agent-log-refresh-session-onelines)
      (should-not (agent-log-session-oneline "s2")))))

(ert-deftest agent-log-test-session-oneline/sentinel-is-nil ()
  "Report a session with nothing to summarize as having no summary.
The sentinel means \"already processed, empty\"; showing it in a menu
would announce the emptiness instead of staying quiet about it."
  (agent-log-test--with-temp-dir
    (let ((agent-log-rendered-directory agent-log-test--dir)
          (agent-log--session-oneline-cache nil)
          (agent-log--session-oneline-cache-state nil))
      (agent-log-test--write-oneline-index
       (list (cons "s1" agent-log--no-conversation-sentinel)))
      ;; Guard the premise: a nil or empty sentinel would make this
      ;; test pass whatever the sentinel check did.
      (should (> (length agent-log--no-conversation-sentinel) 0))
      (agent-log-refresh-session-onelines)
      (should-not (agent-log-session-oneline "s1")))))

(ert-deftest agent-log-test-session-oneline/empty-cache-is-nil ()
  "Return nil before the cache has ever been filled."
  (let ((agent-log--session-oneline-cache nil))
    (should-not (agent-log-session-oneline "s1"))))

(ert-deftest agent-log-test-refresh-onelines/skips-unchanged-index ()
  "Do not reread the index when its size and mtime are unchanged."
  (agent-log-test--with-temp-dir
    (let ((agent-log-rendered-directory agent-log-test--dir)
          (agent-log--session-oneline-cache nil)
          (agent-log--session-oneline-cache-state nil)
          (reads 0))
      (agent-log-test--write-oneline-index '(("s1" . "Fix the parser")))
      (let ((real (symbol-function 'agent-log--read-index-strict)))
        (cl-letf (((symbol-function 'agent-log--read-index-strict)
                   (lambda () (cl-incf reads) (funcall real))))
          (should (agent-log-refresh-session-onelines))
          (should-not (agent-log-refresh-session-onelines))
          (should (= reads 1))
          (should (agent-log-refresh-session-onelines t))
          (should (= reads 2)))))))

(ert-deftest agent-log-test-refresh-onelines/fills-names-and-runs-hook ()
  "A rebuild caches each summary's name and then runs the hook, once."
  (agent-log-test--with-temp-dir
    (let* ((agent-log-rendered-directory agent-log-test--dir)
           (agent-log--session-oneline-cache nil)
           (agent-log--session-name-cache nil)
           (agent-log--session-oneline-cache-state nil)
           seen
           (agent-log-session-onelines-refreshed-hook
            (list (lambda () (push (agent-log-session-name "s1") seen))))
           (index (make-hash-table :test #'equal)))
      (should-not (agent-log-session-name "s1"))
      (puthash "s1" '(:summary-oneline "Fix it" :summary-name "parser-fix")
               index)
      (puthash "s2" '(:summary-oneline "Fix it" :summary-name nil) index)
      (agent-log--write-index index)
      (agent-log-refresh-session-onelines)
      (agent-log-refresh-session-onelines)
      (should (equal seen '("parser-fix")))
      (should-not (agent-log-session-name "s2")))))

(ert-deftest agent-log-test-refresh-onelines/rebuilds-on-change ()
  "Reread the index once its file state changes."
  (agent-log-test--with-temp-dir
    (let ((agent-log-rendered-directory agent-log-test--dir)
          (agent-log--session-oneline-cache nil)
          (agent-log--session-oneline-cache-state nil))
      (agent-log-test--write-oneline-index '(("s1" . "Fix the parser")))
      (agent-log-refresh-session-onelines)
      (agent-log-test--write-oneline-index
       '(("s1" . "Fix the parser and the printer")))
      (should (agent-log-refresh-session-onelines))
      (should (equal (agent-log-session-oneline "s1")
                     "Fix the parser and the printer")))))

(ert-deftest agent-log-test-refresh-onelines/drops-removed-entries ()
  "Forget the one-liners of sessions the index no longer lists.
Rebuilding into a fresh table is what makes this true; merging into the
existing cache would leave a departed session's summary behind, to be
shown against whatever later claims its id."
  (agent-log-test--with-temp-dir
    (let ((agent-log-rendered-directory agent-log-test--dir)
          (agent-log--session-oneline-cache nil)
          (agent-log--session-oneline-cache-state nil))
      (agent-log-test--write-oneline-index
       '(("s1" . "Fix the parser") ("s2" . "Ship the release")))
      (agent-log-refresh-session-onelines)
      (should (equal (agent-log-session-oneline "s2") "Ship the release"))
      (agent-log-test--write-oneline-index '(("s1" . "Fix the parser")))
      (should (agent-log-refresh-session-onelines))
      (should (equal (agent-log-session-oneline "s1") "Fix the parser"))
      (should-not (agent-log-session-oneline "s2")))))

(ert-deftest agent-log-test-refresh-onelines/corrupt-index-signals ()
  "Signal on a corrupt index rather than emptying a good cache.
Reading corruption as an empty index would blank every annotation, and
recording the corrupt file's state alongside it would keep any later
refresh from noticing until the file changed again."
  (agent-log-test--with-temp-dir
    (let* ((agent-log-rendered-directory agent-log-test--dir)
           (cache (make-hash-table :test #'equal))
           (agent-log--session-oneline-cache cache)
           (agent-log--session-oneline-cache-state nil))
      (puthash "s1" "Fix the parser" cache)
      (with-temp-file (agent-log--index-file)
        (insert "(not a hash table)\n"))
      (should-error (agent-log-refresh-session-onelines))
      (should (eq agent-log--session-oneline-cache cache))
      (should (equal (agent-log-session-oneline "s1") "Fix the parser"))
      (should-not agent-log--session-oneline-cache-state))))

(ert-deftest agent-log-test-refresh-onelines/missing-index-keeps-cache ()
  "Leave the cache alone when the index file does not exist."
  (agent-log-test--with-temp-dir
    (let* ((agent-log-rendered-directory agent-log-test--dir)
           (cache (make-hash-table :test #'equal))
           (agent-log--session-oneline-cache cache)
           (agent-log--session-oneline-cache-state '(1 . (0 0))))
      (puthash "s1" "Fix the parser" cache)
      (should-not (agent-log-refresh-session-onelines))
      (should (equal (agent-log-session-oneline "s1") "Fix the parser")))))

(ert-deftest agent-log-test-index-merge/new-entry ()
  "Merges properties into a new index entry."
  (let ((index (make-hash-table :test #'equal)))
    (agent-log--index-merge index "s1" (list :file "/a.md" :jsonl-size 100))
    (let ((entry (gethash "s1" index)))
      (should (equal (plist-get entry :file) "/a.md"))
      (should (equal (plist-get entry :jsonl-size) 100)))))

(ert-deftest agent-log-test-index-merge/update-preserves-existing ()
  "Merging preserves properties not in the new props."
  (let ((index (make-hash-table :test #'equal)))
    (puthash "s1" (list :file "/a.md" :jsonl-size 100 :summary "test") index)
    (agent-log--index-merge index "s1" (list :jsonl-size 200))
    (let ((entry (gethash "s1" index)))
      (should (equal (plist-get entry :file) "/a.md"))
      (should (equal (plist-get entry :jsonl-size) 200))
      (should (equal (plist-get entry :summary) "test")))))

(ert-deftest agent-log-test-index-merge/overwrite-value ()
  "Merging overwrites existing values for matching keys."
  (let ((index (make-hash-table :test #'equal)))
    (puthash "s1" (list :file "/old.md") index)
    (agent-log--index-merge index "s1" (list :file "/new.md"))
    (should (equal (plist-get (gethash "s1" index) :file) "/new.md"))))

(ert-deftest agent-log-test-read-index/caches-until-file-changes ()
  "Reuses the parsed index while the file is unchanged, rereads when it is."
  (agent-log-test--with-temp-dir
    (let ((agent-log-rendered-directory agent-log-test--dir)
          (agent-log--index-cache nil)
          (agent-log--index-cache-state nil)
          (reads 0))
      (with-temp-file (agent-log--index-file)
        (prin1 (let ((h (make-hash-table :test #'equal)))
                 (puthash "a" '(:file "a.md") h) h)
               (current-buffer)))
      (cl-letf* ((real (symbol-function 'agent-log--read-index-from-disk))
                 ((symbol-function 'agent-log--read-index-from-disk)
                  (lambda () (cl-incf reads) (funcall real))))
        (let ((first (agent-log--read-index)))
          (should (eq first (agent-log--read-index)))
          (should (= reads 1))
          ;; A write through the package keeps the cache current.
          (puthash "b" '(:file "b.md") first)
          (agent-log--write-index first)
          (should (eq first (agent-log--read-index)))
          (should (= reads 1))
          ;; An external writer, such as a sweep worker, invalidates it.
          (sleep-for 0.02)
          (with-temp-file (agent-log--index-file)
            (prin1 (let ((h (make-hash-table :test #'equal)))
                     (puthash "c" '(:file "c.md") h) h)
                   (current-buffer)))
          (let ((fresh (agent-log--read-index)))
            (should (= reads 2))
            (should (gethash "c" fresh))
            (should-not (gethash "a" fresh))))))))

(ert-deftest agent-log-test-repair-rendered-index/migrates-unknown-entry ()
  "Re-renders unknown-folder index entries to their real project path."
  (agent-log-test--with-temp-dir
    (let* ((agent-log-rendered-directory
            (expand-file-name "rendered" agent-log-test--dir))
           (jsonl-path (agent-log-test--write-file
                        "session.jsonl"
                        (concat
                         "{\"type\":\"progress\",\"cwd\":\"/Users/me/project\",\"timestamp\":\"2026-06-04T10:21:52Z\"}\n"
                         "{\"type\":\"user\",\"timestamp\":\"2026-06-04T10:21:52Z\",\"message\":{\"role\":\"user\",\"content\":\"Hello project\"}}\n")))
           (old-rendered (agent-log-test--write-file
                          "rendered/unknown/unknown_untitled.md"
                          "<!-- session: s1 -->\n"))
           (index (make-hash-table :test #'equal)))
      (puthash "s1" (list :file old-rendered
                          :jsonl-size 1
                          :summary "Existing abstract"
                          :summary-oneline "Existing abstract")
               index)
      (agent-log--write-index index)
      (cl-letf (((symbol-function 'agent-log--find-session-file-any)
                 (lambda (sid)
                   (and (equal sid "s1") jsonl-path)))
                ((symbol-function 'agent-log--backend-for-file)
                 (lambda (&rest _) agent-log-test--claude-backend)))
        (should (= (agent-log-repair-rendered-index) 1)))
      (let* ((entry (gethash "s1" (agent-log--read-index)))
             (new-file (plist-get entry :file)))
        (should (string-match-p "/project/" new-file))
        (should-not (string-match-p "/unknown/" new-file))
        (should (file-exists-p old-rendered))
        (should (file-exists-p new-file))
        (should (equal (plist-get entry :summary) "Existing abstract"))))))

(ert-deftest agent-log-test-backfill-rendered-summaries ()
  "Writes stored summaries into existing rendered Markdown files."
  (agent-log-test--with-temp-dir
    (let* ((agent-log-rendered-directory
            (expand-file-name "rendered" agent-log-test--dir))
           (rendered (agent-log-test--write-file
                      "rendered/project/session.md"
                      "<!-- session: s1 -->\n\n# Session: project — 2026-06-04\n\n---\n\n## User — now\n\nHello\n"))
           (index (make-hash-table :test #'equal)))
      (puthash "s1" (list :file rendered
                          :summary "Existing abstract"
                          :summary-oneline "Existing abstract")
               index)
      (agent-log--write-index index)
      (should (= (agent-log-backfill-rendered-summaries) 1))
      (let ((content (with-temp-buffer
                       (insert-file-contents rendered)
                       (buffer-string))))
        (should (string-match-p
                 "^> \\*\\*Summary\\*\\*: Existing abstract" content)))
      (should (= (agent-log-backfill-rendered-summaries) 0)))))

(ert-deftest agent-log-test-rendered-index-audit/classifies-summary-state ()
  "Classifies rendered index entries by actionable summary state."
  (agent-log-test--with-temp-dir
    (let* ((agent-log-rendered-directory
            (expand-file-name "rendered" agent-log-test--dir))
           (source (agent-log-test--write-file
                    "source/session.jsonl"
                    "{\"type\":\"user\",\"message\":{\"content\":\"Hello\"}}\n"))
           (present-rendered
            (agent-log-test--write-file
             "rendered/project/present.md"
             (format "<!-- source: %s -->\n\n# Session: project\n" source)))
           (missing-rendered
            (agent-log-test--write-file
             "rendered/project/missing.md"
             "<!-- source: /tmp/not-present.jsonl -->\n\n# Session: project\n"))
           (index (make-hash-table :test #'equal)))
      (puthash "real" (list :file present-rendered
                            :summary "Summary"
                            :summary-oneline "Summary"
                            :summary-conversation-hash "v2:abc")
               index)
      (puthash "none" (list :file present-rendered
                            :summary agent-log--no-conversation-sentinel
                            :summary-oneline agent-log--no-conversation-sentinel
                            :summary-conversation-hash "v2:def")
               index)
      (puthash "source-present" (list :file present-rendered) index)
      (puthash "rendered-only" (list :file missing-rendered) index)
      (puthash "stale" nil index)
      (agent-log--write-index index)
      (let ((audit (agent-log-rendered-index-audit)))
        (should (= (plist-get audit :total) 5))
        (should (= (plist-get audit :real-summary) 1))
        (should (= (plist-get audit :no-conversation) 1))
        (should (= (plist-get audit :source-present-missing-summary) 1))
        (should (= (plist-get audit :rendered-only-missing-summary) 1))
        (should (= (plist-get audit :stale-index-entry) 1))))))

(ert-deftest agent-log-test-clean-test-index-entries/removes-fixtures ()
  "Removes stale test fixture entries from the rendered index."
  (agent-log-test--with-temp-dir
    (let* ((agent-log-rendered-directory
            (expand-file-name "rendered" agent-log-test--dir))
           (rendered (agent-log-test--write-file
                      "rendered/project/session.md"
                      "<!-- session: real -->\n"))
           (index (make-hash-table :test #'equal)))
      (puthash "test-sid" nil index)
      (puthash "test-session-id" (list :jsonl-size 10) index)
      (puthash "real" (list :file rendered) index)
      (agent-log--write-index index)
      (should (= (agent-log-clean-test-index-entries) 2))
      (let ((loaded (agent-log--read-index)))
        (should-not (gethash "test-sid" loaded))
        (should-not (gethash "test-session-id" loaded))
        (should (gethash "real" loaded))))))

(ert-deftest agent-log-test-rendered-only-summary-candidates ()
  "Finds only missing-summary entries whose rendered files are source-only."
  (agent-log-test--with-temp-dir
    (let* ((agent-log-rendered-directory
            (expand-file-name "rendered" agent-log-test--dir))
           (source (agent-log-test--write-file
                    "source/session.jsonl"
                    "{\"type\":\"user\",\"message\":{\"content\":\"Hello\"}}\n"))
           (source-rendered
            (agent-log-test--write-file
             "rendered/project/source.md"
             (format "<!-- source: %s -->\n\n# Session: project\n" source)))
           (rendered-only
            (agent-log-test--write-file
             "rendered/project/rendered-only.md"
             "<!-- source: /tmp/not-present.jsonl -->\n\n# Session: project\n"))
           (index (make-hash-table :test #'equal)))
      (puthash "source-present" (list :file source-rendered) index)
      (puthash "rendered-only" (list :file rendered-only) index)
      (puthash "summarized" (list :file rendered-only
                                  :summary "Summary"
                                  :summary-oneline "Summary"
                                  :summary-conversation-hash "v2:abc")
               index)
      (agent-log--write-index index)
      (let ((candidates (agent-log--rendered-only-summary-candidates index)))
        (should (= (length candidates) 1))
        (should (equal (caar candidates) "rendered-only"))))))

(ert-deftest agent-log-test-summarize-rendered-handle-success/marks-recovered ()
  "Stores rendered-only summaries with explicit recovery metadata."
  (agent-log-test--with-temp-dir
    (let* ((agent-log-rendered-directory
            (expand-file-name "rendered" agent-log-test--dir))
           (rendered (agent-log-test--write-file
                      "rendered/project/session.md"
                      (concat "<!-- session: s1 -->\n\n"
                              "# Session: project\n\n"
                              "---\n\n"
                              "## User — now\n\nHello\n")))
           (index (make-hash-table :test #'equal))
           (text "User: Hello"))
      (puthash "s1" (list :file rendered) index)
      (agent-log--write-index index)
      (agent-log--summarize-rendered-handle-success
       "{\"oneline\":\"Greeting\",\"summary\":\"The user greeted the assistant.\",\"name\":\"greeting\"}"
       "s1" rendered text nil 0 1 1)
      (let* ((entry (gethash "s1" (agent-log--read-index)))
             (content (with-temp-buffer
                        (insert-file-contents rendered)
                        (buffer-string))))
        (should (equal (plist-get entry :summary-oneline) "Greeting"))
        (should (equal (plist-get entry :summary-name) "greeting"))
        (should (equal (plist-get entry :summary-source) :rendered-markdown))
        (should (equal (plist-get entry :summary-rendered-file) rendered))
        (should (plist-get entry :summary-recovered-from-rendered))
        (should (string-match-p
                 "^> \\*\\*Summary\\*\\*: The user greeted the assistant\\."
                 content))))))

(ert-deftest agent-log-test-summarize-rendered-handle-failure/finishes ()
  "A rendered-only summary failure advances the recovery loop."
  (let ((agent-log--rendered-summary-active t)
        (agent-log--rendered-summary-generation 1)
        (agent-log--rendered-summary-stop nil))
    (cl-letf (((symbol-function 'run-with-timer)
               (lambda (_secs _repeat fn &rest args)
                 (apply fn args))))
      (agent-log--summarize-rendered-handle-failure
       "s1" nil 0 1 1)
      (should-not agent-log--rendered-summary-active))))

;;;;; Tool result extraction

(ert-deftest agent-log-test-extract-tool-result-text/string ()
  "Extracts text from string content."
  (should (equal (agent-log--extract-tool-result-text "hello") "hello")))

(ert-deftest agent-log-test-extract-tool-result-text/list ()
  "Extracts text from list content."
  (let ((content (list (list :type "text" :text "part 1")
                       (list :type "text" :text "part 2"))))
    (should (equal (agent-log--extract-tool-result-text content)
                   "part 1\npart 2"))))

(ert-deftest agent-log-test-extract-tool-result-text/non-text-items ()
  "Handles non-text items in list content."
  (let ((content (list (list :type "image" :data "...")
                       (list :type "text" :text "hello"))))
    (should (equal (agent-log--extract-tool-result-text content) "\nhello"))))

(ert-deftest agent-log-test-extract-tool-result-text/nil ()
  "Returns empty string for nil content."
  (should (equal (agent-log--extract-tool-result-text nil) "")))

(ert-deftest agent-log-test-extract-tool-result-text/unexpected-type ()
  "Returns empty string for unexpected types."
  (should (equal (agent-log--extract-tool-result-text 42) "")))

;;;;; Tool input summarization

(ert-deftest agent-log-test-summarize-read ()
  "Summarizes Read tool input."
  (let ((result (agent-log--summarize-tool-input
                 "Read" (list :file_path "/tmp/test.el"))))
    (should (string-match-p "/tmp/test.el" result))))

(ert-deftest agent-log-test-summarize-write ()
  "Summarizes Write tool input."
  (let ((result (agent-log--summarize-tool-input
                 "Write" (list :file_path "/tmp/out.md"))))
    (should (string-match-p "/tmp/out.md" result))))

(ert-deftest agent-log-test-summarize-edit ()
  "Summarizes Edit tool input with file and old_string."
  (let ((result (agent-log--summarize-tool-input
                 "Edit" (list :file_path "/tmp/test.el"
                              :old_string "defun old-func"))))
    (should (string-match-p "/tmp/test.el" result))
    (should (string-match-p "defun old-func" result))))

(ert-deftest agent-log-test-summarize-edit/missing-fields ()
  "Handles Edit tool with missing fields."
  (let ((agent-log--backend agent-log-test--claude-backend))
    (let ((result (agent-log--summarize-tool-input "Edit" (list))))
      (should (string-match-p "\\?" result)))))

(ert-deftest agent-log-test-summarize-bash ()
  "Summarizes Bash tool input."
  (let ((result (agent-log--summarize-tool-input
                 "Bash" (list :command "git status"))))
    (should (string-match-p "git status" result))))

(ert-deftest agent-log-test-summarize-grep/with-path ()
  "Summarizes Grep with pattern and path."
  (let ((result (agent-log--summarize-tool-input
                 "Grep" (list :pattern "defun" :path "/src"))))
    (should (string-match-p "defun" result))
    (should (string-match-p "/src" result))))

(ert-deftest agent-log-test-summarize-grep/without-path ()
  "Summarizes Grep with pattern only."
  (let ((result (agent-log--summarize-tool-input
                 "Grep" (list :pattern "TODO"))))
    (should (string-match-p "TODO" result))
    (should-not (string-match-p " in " result))))

(ert-deftest agent-log-test-summarize-glob ()
  "Summarizes Glob tool input."
  (let ((result (agent-log--summarize-tool-input
                 "Glob" (list :pattern "**/*.el"))))
    (should (string-match-p "\\*\\*/\\*\\.el" result))))

(ert-deftest agent-log-test-summarize-web-fetch ()
  "Summarizes WebFetch tool input."
  (let ((result (agent-log--summarize-tool-input
                 "WebFetch" (list :url "https://example.com"))))
    (should (string-match-p "example.com" result))))

(ert-deftest agent-log-test-summarize-web-search ()
  "Summarizes WebSearch tool input."
  (let ((result (agent-log--summarize-tool-input
                 "WebSearch" (list :query "emacs lisp testing"))))
    (should (string-match-p "emacs lisp testing" result))))

(ert-deftest agent-log-test-summarize-task/with-type ()
  "Summarizes Task tool with subagent_type."
  (let ((result (agent-log--summarize-tool-input
                 "Task" (list :subagent_type "Explore"
                              :description "Find all tests"))))
    (should (string-match-p "Explore" result))
    (should (string-match-p "Find all tests" result))))

(ert-deftest agent-log-test-summarize-task/without-type ()
  "Summarizes Task tool without subagent_type."
  (let ((result (agent-log--summarize-tool-input
                 "Task" (list :description "Find all tests"))))
    (should (string-match-p "Find all tests" result))))

(ert-deftest agent-log-test-summarize-unknown-tool/falls-back-to-generic ()
  "Falls back to generic summary for unknown tools."
  (let ((result (agent-log--summarize-tool-input
                 "CustomTool" (list :foo "bar" :baz "qux"))))
    (should (string-match-p "foo" result))
    (should (string-match-p "bar" result))))

(ert-deftest agent-log-test-summarize-generic/valid-plist ()
  "Generic summary formats plist keys and values."
  (let ((result (agent-log--summarize-tool-input-generic
                 (list :name "test" :value "42"))))
    (should (string-match-p "name" result))
    (should (string-match-p "test" result))
    (should (string-match-p "value" result))
    (should (string-match-p "42" result))))

(ert-deftest agent-log-test-summarize-generic/invalid-plist ()
  "Returns empty string for non-plist input."
  (should (equal (agent-log--summarize-tool-input-generic '(a b c)) ""))
  (should (equal (agent-log--summarize-tool-input-generic "string") ""))
  (should (equal (agent-log--summarize-tool-input-generic nil) "")))

;;;;; Rendering

(ert-deftest agent-log-test-render-entry/user-string-content ()
  "Renders user entry with string content."
  (let ((entry (list :type "user"
                     :timestamp "2023-11-14T12:00:00Z"
                     :message (list :role "user" :content "Hello"))))
    (let ((result (agent-log--render-entry entry)))
      (should (string-match-p "## User" result))
      (should (string-match-p "Hello" result)))))

(ert-deftest agent-log-test-render-entry/assistant ()
  "Renders assistant entry."
  (let ((entry (list :type "assistant"
                     :timestamp "2023-11-14T12:00:00Z"
                     :message (list :role "assistant"
                                    :content (list (list :type "text"
                                                         :text "Response"))))))
    (let ((result (agent-log--render-entry entry)))
      (should (string-match-p "## Assistant" result))
      (should (string-match-p "Response" result)))))

(ert-deftest agent-log-test-render-entry/no-message ()
  "Returns empty string for entry without message."
  (let ((entry (list :type "user")))
    (should (equal (agent-log--render-entry entry) ""))))

(ert-deftest agent-log-test-render-entry/unknown-role ()
  "Returns empty string for unknown role."
  (let ((entry (list :type "system"
                     :message (list :role "system" :content "foo"))))
    (should (equal (agent-log--render-entry entry) ""))))

(ert-deftest agent-log-test-render-entry/scrubs-nul-chars ()
  "Replaces NUL characters in rendered output with a visible symbol."
  (let ((entry (list :type "user"
                     :timestamp "2023-11-14T12:00:00Z"
                     :message (list :role "user"
                                    :content "transforming \0virtual:entry"))))
    (let ((result (agent-log--render-entry entry)))
      (should-not (string-search "\0" result))
      (should (string-search "␀virtual:entry" result)))))

(ert-deftest agent-log-test-render-user-turn/string ()
  "Renders string user content."
  (let ((result (agent-log--render-user-turn "Hello" "2023-11-14")))
    (should (string-match-p "## User — 2023-11-14" result))
    (should (string-match-p "Hello" result))
    (should (string-match-p "^---" result))))

(ert-deftest agent-log-test-render-user-turn/list-with-text ()
  "Renders list content with text."
  (let ((content (list (list :type "text" :text "My question"))))
    (let ((result (agent-log--render-user-turn content "ts")))
      (should (string-match-p "## User" result))
      (should (string-match-p "My question" result)))))

(ert-deftest agent-log-test-render-user-turn/only-tool-results ()
  "Renders tool results without User heading."
  (let ((content (list (list :type "tool_result"
                             :content "result text"))))
    (let ((result (agent-log--render-user-turn content "ts")))
      (should-not (string-match-p "## User" result))
      (should (string-match-p "Tool result" result)))))

(ert-deftest agent-log-test-render-user-turn/empty-content ()
  "Returns empty string for empty list content."
  (should (equal (agent-log--render-user-turn (list) "ts") "")))

(ert-deftest agent-log-test-render-user-turn/whitespace-only-text ()
  "Returns empty for whitespace-only text items."
  (let ((content (list (list :type "text" :text "   "))))
    (should (equal (agent-log--render-user-turn content "ts") ""))))

(ert-deftest agent-log-test-render-assistant-turn/text ()
  "Renders assistant text content."
  (let ((content (list (list :type "text" :text "Here's the fix."))))
    (let ((result (agent-log--render-assistant-turn content "ts")))
      (should (string-match-p "## Assistant — ts" result))
      (should (string-match-p "Here's the fix." result)))))

(ert-deftest agent-log-test-render-assistant-turn/empty-body ()
  "Returns empty string for assistant turn with no visible content."
  (let ((content (list)))
    (should (equal (agent-log--render-assistant-turn content "ts") ""))))

(ert-deftest agent-log-test-render-assistant-body/mixed-content ()
  "Renders mixed thinking, text, and tool_use items."
  (let ((content (list (list :type "thinking" :thinking "Let me think...")
                       (list :type "text" :text "Here's my answer.")
                       (list :type "tool_use" :name "Bash"
                             :input (list :command "ls")))))
    (let ((result (agent-log--render-assistant-body content)))
      (should (string-match-p "#### Thinking" result))
      (should (string-match-p "Here's my answer." result))
      (should (string-match-p "#### Tool: Bash" result)))))

(ert-deftest agent-log-test-render-assistant-body/skips-empty-text ()
  "Skips empty text items."
  (let ((content (list (list :type "text" :text "")
                       (list :type "text" :text "  ")
                       (list :type "text" :text "Actual content"))))
    (let ((result (agent-log--render-assistant-body content)))
      (should (string-match-p "Actual content" result))
      ;; Should only have one text block, not three
      (should (= (length (split-string result "Actual content")) 2)))))

(ert-deftest agent-log-test-render-thinking ()
  "Renders thinking block with heading."
  (let ((item (list :type "thinking" :thinking "Analyzing the code...")))
    (let ((result (agent-log--render-thinking item)))
      (should (string-match-p "^#### Thinking" result))
      (should (string-match-p "Analyzing the code..." result)))))

(ert-deftest agent-log-test-render-thinking/truncation ()
  "Truncates long thinking blocks."
  (let* ((agent-log-max-tool-result-length 20)
         (item (list :type "thinking"
                     :thinking "This is a very long thinking block that should be truncated"))
         (result (agent-log--render-thinking item)))
    (should (string-match-p "…" result))))

(ert-deftest agent-log-test-render-thinking/collapses-newlines ()
  "Collapses multiple consecutive newlines."
  (let ((item (list :type "thinking" :thinking "line1\n\n\n\nline2")))
    (let ((result (agent-log--render-thinking item)))
      (should-not (string-match-p "\n\n\n" result)))))

(ert-deftest agent-log-test-render-thinking/empty-text ()
  "Returns empty string when thinking text is empty or missing."
  (should (string-empty-p (agent-log--render-thinking (list :type "thinking" :thinking ""))))
  (should (string-empty-p (agent-log--render-thinking (list :type "thinking"))))
  (should (string-empty-p (agent-log--render-thinking (list :type "thinking" :thinking "  ")))))

(ert-deftest agent-log-test-render-tool-use ()
  "Renders tool_use item with summary."
  (let ((item (list :type "tool_use" :name "Read"
                    :input (list :file_path "/tmp/test.el"))))
    (let ((result (agent-log--render-tool-use item)))
      (should (string-match-p "^#### Tool: Read" result))
      (should (string-match-p "/tmp/test.el" result)))))

(ert-deftest agent-log-test-render-tool-result ()
  "Renders tool_result as blockquote."
  (let ((item (list :type "tool_result" :content "File contents here")))
    (let ((result (agent-log--render-tool-result item)))
      (should (string-match-p "^#### Tool result" result))
      (should (string-match-p "> File contents here" result)))))

(ert-deftest agent-log-test-render-tool-result/multiline ()
  "Renders multiline tool result with blockquote continuation."
  (let ((item (list :type "tool_result" :content "line1\nline2\nline3")))
    (let ((result (agent-log--render-tool-result item)))
      (should (string-match-p "> line1" result))
      (should (string-match-p "> line2" result))
      (should (string-match-p "> line3" result)))))

(ert-deftest agent-log-test-collect-user-text/filters-text ()
  "Collects only text items from content."
  (let ((content (list (list :type "text" :text "question")
                       (list :type "tool_result" :content "result")
                       (list :type "text" :text "followup"))))
    (let ((result (agent-log--collect-user-text content)))
      (should (= (length result) 2))
      (should (string-match-p "question" (car result)))
      (should (string-match-p "followup" (cadr result))))))

(ert-deftest agent-log-test-collect-user-text/empty-text-excluded ()
  "Excludes empty and whitespace-only text items."
  (let ((content (list (list :type "text" :text "")
                       (list :type "text" :text "  \n  ")
                       (list :type "text" :text "real text"))))
    (let ((result (agent-log--collect-user-text content)))
      (should (= (length result) 1))
      (should (string-match-p "real text" (car result))))))

(ert-deftest agent-log-test-collect-tool-results ()
  "Collects only tool_result items."
  (let ((content (list (list :type "text" :text "text")
                       (list :type "tool_result" :content "result 1")
                       (list :type "tool_result" :content "result 2"))))
    (should (= (length (agent-log--collect-tool-results content)) 2))))

;;;;; Front matter

(ert-deftest agent-log-test-render-front-matter ()
  "Renders front matter with session metadata."
  (let ((result (agent-log--render-front-matter "abc-123" "/tmp/test.jsonl" 5000)))
    (should (string-match-p "<!-- session: abc-123 -->" result))
    (should (string-match-p "<!-- source: /tmp/test.jsonl -->" result))
    (should (string-match-p "<!-- jsonl-size: 5000 -->" result))
    (should (string-match-p "<!-- rendered: " result))))

(ert-deftest agent-log-test-render-front-matter/nil-size ()
  "Handles nil size with fallback to 0."
  (let ((result (agent-log--render-front-matter "id" "/tmp/x.jsonl" nil)))
    (should (string-match-p "<!-- jsonl-size: 0 -->" result))))

;;;;; Session metadata extraction

(ert-deftest agent-log-test-extract-session-metadata-from-entries ()
  "Extracts project and date from entries."
  (let ((entries (list (list :type "progress" :cwd "/home/user/project")
                       (list :type "user"
                             :timestamp "2023-11-14T12:00:00Z"
                             :message (list :role "user" :content "hello")))))
    (let ((result (agent-log--extract-session-metadata-from-entries entries)))
      (should (equal (plist-get result :project) "project"))
      (should (string-match-p "2023-11-14" (plist-get result :date))))))

(ert-deftest agent-log-test-extract-session-metadata-from-entries/no-progress ()
  "Returns \"unknown\" project when no progress entry."
  (let ((entries (list (list :type "user"
                             :timestamp "2023-11-14T12:00:00Z"
                             :message (list :role "user" :content "hi")))))
    (let ((result (agent-log--extract-session-metadata-from-entries entries)))
      (should (equal (plist-get result :project) "unknown")))))

(ert-deftest agent-log-test-extract-session-metadata-from-entries/progress-date ()
  "Uses progress timestamp when no conversation timestamp exists."
  (let ((entries (list (list :type "progress"
                             :cwd "/home/user/project"
                             :timestamp "2023-11-14T12:00:00Z"))))
    (let ((result (agent-log--extract-session-metadata-from-entries entries)))
      (should (equal (plist-get result :project) "project"))
      (should (string-match-p "2023-11-14" (plist-get result :date))))))

;;;;; Rendered filepath

(ert-deftest agent-log-test-rendered-filepath/generates-path ()
  "Generates a valid rendered filepath."
  (let* ((agent-log-rendered-directory "/tmp/rendered")
         (metadata (list :timestamp 1700000000000
                         :project "/home/user/my-app"
                         :display "Fix the bug"
                         :backend agent-log-test--claude-backend))
         (result (agent-log--rendered-filepath "session-1" metadata)))
    (should (string-match-p "/tmp/rendered/my-app/" result))
    (should (string-match-p
             "fix-the-bug--claude-code--session-1\\.md$" result))
    (should (string-match-p "2023-11-14_" result))))

(ert-deftest agent-log-test-rendered-filepath/missing-timestamp ()
  "Handles missing (non-numeric) timestamp."
  (let* ((agent-log-rendered-directory "/tmp/rendered")
         (metadata (list :timestamp nil
                         :project "/project"
                         :display "test"
                         :backend agent-log-test--claude-backend)))
    (let ((result (agent-log--rendered-filepath "s1" metadata)))
      (should (string-match-p
               "unknown_test--claude-code--s1\\.md" result)))))

(ert-deftest agent-log-test-rendered-filepath/empty-display ()
  "Handles empty display text."
  (let* ((agent-log-rendered-directory "/tmp/rendered")
         (metadata (list :timestamp 1700000000000
                         :project "/project"
                         :display ""
                         :backend agent-log-test--claude-backend)))
    (let ((result (agent-log--rendered-filepath "s1" metadata)))
      (should (string-match-p
               "untitled--claude-code--s1\\.md" result)))))

(ert-deftest agent-log-test-rendered-filepath/session-identity-is-injective ()
  "Different backend/session identities never share a rendered path."
  (let* ((agent-log-rendered-directory "/tmp/rendered")
         (codex-backend
          (agent-log--make-codex
           :name "Codex" :key 'codex :directory "/tmp/.codex"))
         (base (list :timestamp 1700000000000
                     :project "/project"
                     :display "Same title"))
         (claude-path
          (agent-log--rendered-filepath
           "same-id" (plist-put (copy-sequence base)
                                :backend agent-log-test--claude-backend)))
         (codex-path
          (agent-log--rendered-filepath
           "same-id" (plist-put (copy-sequence base)
                                :backend codex-backend)))
         (other-codex-path
          (agent-log--rendered-filepath
           "other-id" (plist-put (copy-sequence base)
                                 :backend codex-backend))))
    (should-not (equal claude-path codex-path))
    (should-not (equal codex-path other-codex-path))
    (should (string-match-p "--claude-code--same-id\\.md\\'" claude-path))
    (should (string-match-p "--codex--same-id\\.md\\'" codex-path))))

(ert-deftest agent-log-test-rendered-filepath/is-timezone-stable ()
  "Rendered paths use UTC rather than the local timezone."
  (let* ((agent-log-rendered-directory "/tmp/rendered")
         (metadata (list :timestamp 1700000000000
                         :project "/project"
                         :display "Same title"
                         :backend agent-log-test--claude-backend))
         utc-path
         argentina-path)
    (let ((process-environment
           (cons "TZ=UTC"
                 (seq-remove
                  (lambda (entry) (string-prefix-p "TZ=" entry))
                  process-environment))))
      (setq utc-path (agent-log--rendered-filepath "same-id" metadata)))
    (let ((process-environment
           (cons "TZ=America/Argentina/Buenos_Aires"
                 (seq-remove
                  (lambda (entry) (string-prefix-p "TZ=" entry))
                  process-environment))))
      (setq argentina-path
            (agent-log--rendered-filepath "same-id" metadata)))
    (should (equal utc-path argentina-path))))

;;;;; Render to file (integration)

(ert-deftest agent-log-test-render-to-file/basic ()
  "Renders a JSONL file to Markdown."
  (agent-log-test--with-temp-dir
    (let* ((jsonl-content
            (concat
             "{\"type\":\"progress\",\"cwd\":\"/home/user/project\"}\n"
             "{\"type\":\"user\",\"timestamp\":\"2023-11-14T12:00:00Z\","
             "\"message\":{\"role\":\"user\",\"content\":\"Fix the bug\"}}\n"
             "{\"type\":\"assistant\",\"timestamp\":\"2023-11-14T12:00:01Z\","
             "\"message\":{\"role\":\"assistant\",\"content\":"
             "[{\"type\":\"text\",\"text\":\"I'll fix it.\"}]}}\n"))
           (jsonl-path (agent-log-test--write-file "test.jsonl" jsonl-content))
           (output-path (expand-file-name "output.md" agent-log-test--dir))
           (metadata (list :file jsonl-path
                           :timestamp 1700000000000
                           :project "/home/user/project"
                           :display "Fix the bug"
                           :rendered-file output-path))
           (result (agent-log--render-to-file "s1" metadata)))
      (should (equal (plist-get result :file) output-path))
      (should (= (plist-get result :jsonl-size) (string-bytes jsonl-content)))
      (should (= (plist-get result :jsonl-turn)
                 (string-search "{\"type\":\"assistant\"" jsonl-content)))
      ;; File should exist and contain expected content
      (should (file-exists-p output-path))
      (let ((content (with-temp-buffer
                       (insert-file-contents output-path)
                       (buffer-string))))
        (should (string-match-p "<!-- session: s1 -->" content))
        (should (string-match-p "# Session:" content))
        (should (string-match-p "## User" content))
        (should (string-match-p "Fix the bug" content))
        (should (string-match-p "## Assistant" content))
        (should (string-match-p "I'll fix it." content))))))

(ert-deftest agent-log-test-render-to-file/malformed-lines-handled ()
  "Renders correctly even with some malformed JSONL lines."
  (agent-log-test--with-temp-dir
    (let* ((jsonl-content
            (concat
             "CORRUPTED LINE\n"
             "{\"type\":\"user\",\"timestamp\":\"2023-11-14T12:00:00Z\","
             "\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n"
             "ANOTHER BAD LINE\n"))
           (jsonl-path (agent-log-test--write-file "test.jsonl" jsonl-content))
           (output-path (expand-file-name "output.md" agent-log-test--dir))
           (metadata (list :file jsonl-path :timestamp nil :project "" :display ""
                           :rendered-file output-path)))
      (agent-log--render-to-file "s1" metadata)
      (should (file-exists-p output-path))
      (let ((content (with-temp-buffer
                       (insert-file-contents output-path)
                       (buffer-string))))
        (should (string-match-p "## User" content))
        (should (string-match-p "hello" content))))))

(ert-deftest agent-log-test-render-to-file/no-nul-bytes-in-output ()
  "Writes no NUL bytes, which would make Emacs visit the file as binary."
  (agent-log-test--with-temp-dir
    (let* ((jsonl-content
            (concat
             "{\"type\":\"user\",\"timestamp\":\"2023-11-14T12:00:00Z\","
             "\"message\":{\"role\":\"user\",\"content\":"
             "\"transforming \\u0000virtual:entry \\u2014 done\"}}\n"))
           (jsonl-path (agent-log-test--write-file "test.jsonl" jsonl-content))
           (output-path (expand-file-name "output.md" agent-log-test--dir))
           (metadata (list :file jsonl-path :timestamp nil :project "" :display ""
                           :rendered-file output-path)))
      (agent-log--render-to-file "s1" metadata)
      (let ((raw (with-temp-buffer
                   (set-buffer-multibyte nil)
                   (insert-file-contents-literally output-path)
                   (buffer-string))))
        (should-not (string-search "\0" raw)))
      (let ((content (with-temp-buffer
                       (insert-file-contents output-path)
                       (buffer-string))))
        (should (string-search "␀virtual:entry — done" content))))))

(ert-deftest agent-log-test-render-to-file/uses-parsed-metadata-for-path ()
  "Uses metadata parsed from the JSONL when caller metadata is minimal."
  (agent-log-test--with-temp-dir
    (let* ((agent-log-rendered-directory
            (expand-file-name "rendered" agent-log-test--dir))
           (jsonl-path (agent-log-test--write-file
                        "session.jsonl"
                        (concat
                         "{\"type\":\"progress\",\"cwd\":\"/Users/me/project\",\"timestamp\":\"2026-06-04T10:21:52Z\"}\n"
                         "{\"type\":\"user\",\"timestamp\":\"2026-06-04T10:21:52Z\",\"message\":{\"role\":\"user\",\"content\":\"Hello project\"}}\n")))
           (metadata (list :file jsonl-path
                           :timestamp nil
                           :project ""
                           :display ""
                           :backend agent-log-test--claude-backend))
           (result (agent-log--render-to-file "s1" metadata))
           (rendered-path (plist-get result :file))
           (expected-timestamp "2026-06-04_10-21"))
      (should (string-match-p "/project/" rendered-path))
      (should-not (string-match-p "/unknown/" rendered-path))
      (should (string-match-p (concat (regexp-quote expected-timestamp)
                                      "_hello-project--claude-code--s1\\.md\\'")
                              rendered-path)))))

(ert-deftest agent-log-test-render-to-file/persists-summary ()
  "Writes an existing index summary into the rendered Markdown file."
  (agent-log-test--with-temp-dir
    (let* ((agent-log-rendered-directory
            (expand-file-name "rendered" agent-log-test--dir))
           (jsonl-path (agent-log-test--write-file
                        "session.jsonl"
                        (concat
                         "{\"type\":\"progress\",\"cwd\":\"/Users/me/project\",\"timestamp\":\"2026-06-04T07:21:52Z\"}\n"
                         "{\"type\":\"user\",\"timestamp\":\"2026-06-04T07:21:52Z\",\"message\":{\"role\":\"user\",\"content\":\"Hello\"}}\n")))
           (metadata (list :file jsonl-path
                           :timestamp 1780557712000
                           :project "/Users/me/project"
                           :display "Hello"
                           :backend agent-log-test--claude-backend))
           (index (make-hash-table :test #'equal)))
      (puthash "s1" (list :summary "Existing abstract"
                          :summary-oneline "Existing abstract")
               index)
      (agent-log--write-index index)
      (let* ((result (agent-log--render-to-file "s1" metadata))
             (content (with-temp-buffer
                        (insert-file-contents (plist-get result :file))
                        (buffer-string))))
        (should (string-match-p "> \\*\\*Summary\\*\\*: Existing abstract"
                                content))))))

(ert-deftest agent-log-test-render-to-file/offsets ()
  "The result says how far the render goes and where its last turn starts."
  (pcase-dolist
      (`(,key ,lines ,rest ,turn)
       (let ((hello (agent-log-test--said 'claude-code "user" "Hello"))
             (hi (agent-log-test--said 'claude-code "assistant" "Hi"))
             (ask (agent-log-test--said 'codex "user" "Hello"))
             (call (agent-log-test--item :type "function_call" :name "shell"
                                         :arguments "{}" :call_id "c1"))
             (done (agent-log-test--said 'codex "assistant" "Done"))
             (other (agent-log-test--line :type "progress" :cwd "/p")))
         `((claude-code (,hello ,hi) "" ,(length hello))
           ;; The start of a record is not rendered, so it does not count.
           (claude-code (,hello ,hi) "{\"type\":\"us" ,(length hello))
           ;; A whole turn of Codex is many records.
           (codex (,ask ,call ,done) "" ,(length ask))
           ;; Without a message the header and the file's name can change.
           (claude-code (,other) "" nil))))
    (agent-log-test--with-temp-dir
      (let ((log (expand-file-name "log.jsonl" agent-log-test--dir))
            (out (expand-file-name "out.md" agent-log-test--dir))
            (lines (apply #'concat lines)))
        (agent-log-test--write-bytes log (concat lines rest))
        (should (equal (agent-log--render-to-file
                        "s" (list :file log :rendered-file out
                                  :backend (agent-log-test--backend key)))
                       (list :file out :jsonl-size (length lines)
                             :jsonl-turn turn)))
        (should (string-search (format "<!-- jsonl-size: %d -->" (length lines))
                               (agent-log-test--file-text out)))))))

;;;;; Summary parsing

(ert-deftest agent-log-test-parse-summary-response/valid-json ()
  "Parses valid JSON summary response."
  (let ((result (agent-log--parse-summary-response
                 "{\"summary\":\"A detailed summary.\",\"oneline\":\"Short\"}")))
    (should result)
    (should (equal (plist-get result :summary) "A detailed summary."))
    (should (equal (plist-get result :oneline) "Short"))
    (should-not (plist-get result :name))))

(ert-deftest agent-log-test-parse-summary-response/name ()
  "The name is slugified, and one that says nothing is dropped."
  (pcase-dolist (`(,json ,name)
                 '(("\"parser-unicode-fix\"" "parser-unicode-fix")
                   ("\"Parser: Unicode fix\"" "parser-unicode-fix")
                   ("\"\"" nil)
                   ("\" - \"" nil)
                   ("null" nil)
                   ("3" nil)))
    (let ((result (agent-log--parse-summary-response
                   (format "{\"summary\":\"s\",\"oneline\":\"o\",\"name\":%s}"
                           json))))
      (should (equal (plist-get result :oneline) "o"))
      (should (equal (plist-get result :name) name)))))

(ert-deftest agent-log-test-parse-summary-response/with-code-fences ()
  "Parses JSON with markdown code fences."
  (let ((result (agent-log--parse-summary-response
                 "```json\n{\"summary\":\"test\",\"oneline\":\"short\"}\n```")))
    (should result)
    (should (equal (plist-get result :summary) "test"))))

(ert-deftest agent-log-test-parse-summary-response/invalid-json ()
  "Returns nil for invalid JSON."
  (should (null (agent-log--parse-summary-response "not json"))))

(ert-deftest agent-log-test-parse-summary-response/missing-fields ()
  "Returns nil when required fields are missing."
  (should (null (agent-log--parse-summary-response "{\"summary\":\"test\"}")))
  (should (null (agent-log--parse-summary-response "{\"oneline\":\"test\"}"))))

(ert-deftest agent-log-test-parse-summary-response/non-string-fields ()
  "Returns nil when fields are not strings."
  (should (null (agent-log--parse-summary-response
                 "{\"summary\":123,\"oneline\":\"test\"}"))))

(ert-deftest agent-log-test-parse-summary-response/whitespace-trimmed ()
  "Trims whitespace from response."
  (let ((result (agent-log--parse-summary-response
                 "  \n{\"summary\":\"test\",\"oneline\":\"short\"}\n  ")))
    (should result)
    (should (equal (plist-get result :summary) "test"))))

;;;;; Message text extraction

(ert-deftest agent-log-test-extract-message-text/string ()
  "Extracts text from string content."
  (should (equal (agent-log--extract-message-text agent-log-test--claude-backend "hello") "hello")))

(ert-deftest agent-log-test-extract-message-text/list ()
  "Extracts text from list content, ignoring non-text items."
  (let ((content (list (list :type "thinking" :thinking "...")
                       (list :type "text" :text "answer")
                       (list :type "tool_use" :name "Bash"))))
    (should (equal (agent-log--extract-message-text agent-log-test--claude-backend content) "answer"))))

(ert-deftest agent-log-test-extract-message-text/multiple-texts ()
  "Joins multiple text items."
  (let ((content (list (list :type "text" :text "part 1")
                       (list :type "text" :text "part 2"))))
    (should (equal (agent-log--extract-message-text agent-log-test--claude-backend content) "part 1\npart 2"))))

(ert-deftest agent-log-test-extract-message-text/empty ()
  "Returns empty string for nil or non-list/string."
  (should (equal (agent-log--extract-message-text agent-log-test--claude-backend nil) ""))
  (should (equal (agent-log--extract-message-text agent-log-test--claude-backend 42) "")))

(ert-deftest agent-log-test-extract-message-text/skips-empty-text ()
  "Skips empty and whitespace-only text items."
  (let ((content (list (list :type "text" :text "")
                       (list :type "text" :text "   ")
                       (list :type "text" :text "real"))))
    (should (equal (agent-log--extract-message-text agent-log-test--claude-backend content) "real"))))

;;;;; Conversation text extraction

(ert-deftest agent-log-test-extract-conversation-text/basic ()
  "Extracts conversation text from entries."
  (let ((entries (list (list :type "user"
                             :message (list :role "user" :content "question"))
                       (list :type "assistant"
                             :message (list :role "assistant"
                                            :content (list (list :type "text"
                                                                  :text "answer")))))))
    (let ((result (agent-log--extract-conversation-text
                   entries agent-log-test--claude-backend)))
      (should (string-match-p "User: question" result))
      (should (string-match-p "Assistant: answer" result)))))

(ert-deftest agent-log-test-extract-conversation-text/truncation ()
  "Truncates to max content length."
  (let ((agent-log-summary-max-content-length 30)
        (entries (list (list :type "user"
                             :message (list :role "user"
                                            :content "This is a long message that should be truncated"))
                       (list :type "assistant"
                             :message (list :role "assistant"
                                            :content (list (list :type "text"
                                                                  :text "Another long message")))))))
    (let ((result (agent-log--extract-conversation-text
                   entries agent-log-test--claude-backend)))
      (should (<= (length result) 30)))))

(ert-deftest agent-log-test-extract-conversation-text/preserves-tail ()
  "Keeps the end of long sessions for summaries."
  (let ((agent-log-summary-max-content-length 120)
        (entries (list (list :type "user"
                             :message (list :role "user"
                                            :content (make-string 80 ?a)))
                       (list :type "assistant"
                             :message (list :role "assistant"
                                            :content (list (list :type "text"
                                                                  :text "tail marker")))))))
    (let ((result (agent-log--extract-conversation-text
                   entries agent-log-test--claude-backend)))
      (should (<= (length result) 120))
      (should (string-match-p "User: a" result))
      (should (string-match-p "tail marker" result)))))

(ert-deftest agent-log-test-extract-conversation-text/filters-non-conversation ()
  "Excludes non-conversation entries."
  (let ((entries (list (list :type "progress" :cwd "/tmp")
                       (list :type "user"
                             :message (list :role "user" :content "hello")))))
    (let ((result (agent-log--extract-conversation-text
                   entries agent-log-test--claude-backend)))
      (should (string-match-p "User: hello" result))
      (should-not (string-match-p "progress" result)))))

(ert-deftest agent-log-test-conversation-text-from-file/skips-claude-noise ()
  "Skips non-conversation Claude lines before JSON parsing."
  (agent-log-test--with-temp-dir
    (let* ((content (concat "{not-json " (make-string 1000 ?x) "}\n"
                            "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n"))
           (path (agent-log-test--write-file "s1.jsonl" content)))
      (cl-letf (((symbol-function 'agent-log--parse-json-line)
                 (lambda (line)
                   (when (string-prefix-p "{not-json" line)
                     (error "noise line should not be parsed"))
                   (json-parse-string line :object-type 'plist
                                      :array-type 'list))))
        (should (equal (agent-log--conversation-text-from-file
                        path agent-log-test--claude-backend)
                       "User: hello\n\n"))))))

(ert-deftest agent-log-test-conversation-text-from-file/long-record ()
  "Keep a message spanning several reads and the next unterminated line."
  (agent-log-test--with-temp-dir
    (let* ((prefix "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"")
           ;; Split the two bytes of Ω across the first read boundary.
           (text (concat (make-string (- 65535 (length prefix)) ?a)
                         "Ω" (make-string 170000 ?b)))
           (lines (list (concat prefix text "\"}}") (concat prefix "next\"}}")))
           (file (agent-log-test--write-file "long.jsonl" (string-join lines "\n")))
           (expected (concat "User: " text "\n\nUser: next\n\n"))
           (actual (agent-log--conversation-text-from-file-full
                    file agent-log-test--claude-backend)))
      (should (= (length actual) (length expected)))
      (should (string= actual expected)))))

(ert-deftest agent-log-test-conversation-text-from-file/claude-spaced-json ()
  "Extracts Claude conversation text from JSON with spaces."
  (agent-log-test--with-temp-dir
    (let* ((content "{\"type\": \"user\", \"message\": {\"role\": \"user\", \"content\": \"hello\"}}\n")
           (path (agent-log-test--write-file "s1.jsonl" content)))
      (should (equal (agent-log--conversation-text-from-file
                      path agent-log-test--claude-backend)
                     "User: hello\n\n")))))

(ert-deftest agent-log-test-conversation-text-from-file/skips-claude-local-commands ()
  "Skips Claude local command XML entries in summary text."
  (agent-log-test--with-temp-dir
    (let* ((content
            (concat
             "{\"type\":\"user\",\"message\":{\"role\":\"user\","
             "\"content\":\"<local-command-caveat>ignore</local-command-caveat>\"}}\n"
             "{\"type\":\"user\",\"message\":{\"role\":\"user\","
             "\"content\":\"<command-name>/model</command-name>\"}}\n"
             "{\"type\":\"user\",\"message\":{\"role\":\"user\","
             "\"content\":\"<local-command-stdout>Opus 4.8</local-command-stdout>\"}}\n"
             "{\"type\":\"user\",\"message\":{\"role\":\"user\","
             "\"content\":\"Real question\"}}\n"))
           (path (agent-log-test--write-file "s1.jsonl" content)))
      (should (equal (agent-log--conversation-text-from-file
                      path agent-log-test--claude-backend)
                     "User: Real question\n\n")))))

;;;;; Build summary prompt

(ert-deftest agent-log-test-build-summary-prompt ()
  "Builds a summary prompt wrapping conversation text."
  (let ((result (agent-log--build-summary-prompt "User: hi\nAssistant: hello")))
    (should (string-match-p "Summarize" result))
    (should (string-match-p "User: hi" result))))

;;;;; Group by project

(ert-deftest agent-log-test-group-by-project/basic ()
  "Groups sessions by project."
  (let ((sessions (list (list "s1" :project "/home/user/project-a" :timestamp 3000)
                        (list "s2" :project "/home/user/project-b" :timestamp 2000)
                        (list "s3" :project "/home/user/project-a" :timestamp 1000))))
    (let ((result (agent-log--group-by-project sessions)))
      ;; Should have two groups
      (should (= (length result) 2))
      ;; project-a should be first (most recent timestamp = 3000)
      (should (equal (car (car result)) "project-a"))
      ;; project-a should have 2 sessions
      (should (= (length (cdr (car result))) 2)))))

(ert-deftest agent-log-test-sort-sessions/creation-time ()
  "Sorts sessions by creation timestamp by default."
  (let ((agent-log-session-sort-key 'creation-time)
        (sessions (list (list "older" :timestamp 1000)
                        (list "newer" :timestamp 3000))))
    (should (equal (mapcar #'car (agent-log--sort-sessions sessions))
                   '("newer" "older")))))

(ert-deftest agent-log-test-sort-sessions/modification-time ()
  "Sorts sessions by source file modification time when configured."
  (agent-log-test--with-temp-dir
    (let* ((old-file (agent-log-test--write-file "old.jsonl" "{}\n"))
           (new-file (agent-log-test--write-file "new.jsonl" "{}\n"))
           (agent-log-session-sort-key 'modification-time)
           (sessions (list (list "created-newer" :timestamp 3000
                                 :file old-file)
                           (list "modified-newer" :timestamp 1000
                                 :file new-file))))
      (set-file-times old-file (seconds-to-time 100))
      (set-file-times new-file (seconds-to-time 200))
      (should (equal (mapcar #'car (agent-log--sort-sessions sessions))
                     '("modified-newer" "created-newer"))))))

(ert-deftest agent-log-test-sort-sessions/modification-time-caches-file-state ()
  "Reads source file metadata once per session when sorting by mtime."
  (agent-log-test--with-temp-dir
    (let* ((old-file (agent-log-test--write-file "old.jsonl" "{}\n"))
           (mid-file (agent-log-test--write-file "mid.jsonl" "{}\n"))
           (new-file (agent-log-test--write-file "new.jsonl" "{}\n"))
           (agent-log-session-sort-key 'modification-time)
           (sessions (list (list "old" :timestamp 3000 :file old-file)
                           (list "new" :timestamp 2000 :file new-file)
                           (list "mid" :timestamp 1000 :file mid-file)))
           (orig-file-attributes (symbol-function 'file-attributes))
           (calls 0))
      (set-file-times old-file (seconds-to-time 100))
      (set-file-times mid-file (seconds-to-time 200))
      (set-file-times new-file (seconds-to-time 300))
      (cl-letf (((symbol-function 'file-attributes)
                 (lambda (&rest args)
                   (cl-incf calls)
                   (apply orig-file-attributes args))))
        (agent-log--sort-sessions sessions)
        (should (= calls (length sessions)))))))

(ert-deftest agent-log-test-group-by-project/modification-time ()
  "Orders project groups by the newest session modification time."
  (agent-log-test--with-temp-dir
    (let* ((a-old (agent-log-test--write-file "a-old.jsonl" "{}\n"))
           (a-new (agent-log-test--write-file "a-new.jsonl" "{}\n"))
           (b-new (agent-log-test--write-file "b-new.jsonl" "{}\n"))
           (agent-log-session-sort-key 'modification-time)
           (sessions (list (list "a-old" :project "/home/user/project-a"
                                 :timestamp 3000 :file a-old)
                           (list "b-new" :project "/home/user/project-b"
                                 :timestamp 2000 :file b-new)
                           (list "a-new" :project "/home/user/project-a"
                                 :timestamp 1000 :file a-new))))
      (set-file-times a-old (seconds-to-time 100))
      (set-file-times a-new (seconds-to-time 200))
      (set-file-times b-new (seconds-to-time 300))
      (let ((result (agent-log--group-by-project sessions)))
        (should (equal (car (car result)) "project-b"))
        (should (equal (mapcar #'car (cdr (cadr result)))
                       '("a-new" "a-old")))))))

(ert-deftest agent-log-test-group-by-project/empty ()
  "Returns empty list for no sessions."
  (should (null (agent-log--group-by-project nil))))

(ert-deftest agent-log-test-session-ignored-p/tmp ()
  "Ignores sessions whose project is under the temporary directory."
  (should (agent-log--session-ignored-p (list "s" :project "/tmp/codex-gt")))
  (should (agent-log--session-ignored-p
           (list "s" :project "/private/tmp/codex-gt")))
  (should (agent-log--session-ignored-p (list "s" :project "/tmp"))))

(ert-deftest agent-log-test-session-ignored-p/keeps-real-paths ()
  "Keeps real directories, including names that merely begin with tmp."
  (should-not (agent-log--session-ignored-p (list "s" :project "/Users/me/proj")))
  (should-not (agent-log--session-ignored-p (list "s" :project "/tmpfoo")))
  (should-not (agent-log--session-ignored-p (list "s" :project "/tmp-backups")))
  (should-not (agent-log--session-ignored-p (list "s" :project ""))))

(ert-deftest agent-log-test-sessions-needing-summary/all-need ()
  "Returns all sessions when none have summaries."
  (let ((sessions (list (list "s1" :file "/a.jsonl")
                        (list "s2" :file "/b.jsonl")))
        (index (make-hash-table :test #'equal)))
    (should (= (length (agent-log--sessions-needing-summary sessions index)) 2))))

(ert-deftest agent-log-test-sessions-needing-summary/reuses-session-catalog ()
  "Passes the existing catalog to live-session detection."
  (let* ((backend agent-log-test--codex-backend)
         (sessions (list (list "s1" :file "/a.jsonl" :backend backend)))
         (index (make-hash-table :test #'equal))
         received)
    (cl-letf (((symbol-function 'agent-log--active-backend-instances)
               (lambda () (list backend)))
              ((symbol-function 'agent-log--active-session-ids)
               (lambda (_backend &optional catalog)
                 (setq received catalog)
                 nil)))
      (agent-log--sessions-needing-summary sessions index))
    (should (eq received sessions))))

(ert-deftest agent-log-test-sessions-needing-summary/some-summarized ()
  "Excludes sessions with current summaries."
  (agent-log-test--with-temp-dir
    (let* ((jsonl-content "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n")
           (jsonl-path (agent-log-test--write-file "s1.jsonl" jsonl-content))
           (s1 (list "s1" :file jsonl-path :backend agent-log-test--claude-backend))
           (sessions (list s1 (list "s2" :file "/b.jsonl")))
           (index (make-hash-table :test #'equal)))
      (puthash "s1" (agent-log-test--summary-entry (cdr s1) "A test") index)
      (should (= (length (agent-log--sessions-needing-summary sessions index)) 1))
      (should (equal (caar (agent-log--sessions-needing-summary sessions index)) "s2")))))

(ert-deftest agent-log-test-sessions-needing-summary/all-summarized ()
  "Returns empty when all sessions have current summaries."
  (agent-log-test--with-temp-dir
    (let* ((jsonl-content "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n")
           (s1-path (agent-log-test--write-file "s1.jsonl" jsonl-content))
           (s2-path (agent-log-test--write-file "s2.jsonl" jsonl-content))
           (s1 (list "s1" :file s1-path :backend agent-log-test--claude-backend))
           (s2 (list "s2" :file s2-path :backend agent-log-test--claude-backend))
           (sessions (list s1 s2))
           (index (make-hash-table :test #'equal)))
      (puthash "s1" (agent-log-test--summary-entry (cdr s1) "A") index)
      (puthash "s2" (agent-log-test--summary-entry (cdr s2) "B") index)
      (should (null (agent-log--sessions-needing-summary sessions index))))))

(ert-deftest agent-log-test-sessions-needing-summary/current-check-is-cheap ()
  "Does not parse session JSONL while checking current summaries."
  (agent-log-test--with-temp-dir
    (let* ((jsonl-content "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n")
           (jsonl-path (agent-log-test--write-file "s1.jsonl" jsonl-content))
           (session (list "s1" :file jsonl-path
                          :backend agent-log-test--claude-backend))
           (index (make-hash-table :test #'equal)))
      (puthash "s1" (agent-log-test--summary-entry (cdr session) "A") index)
      (cl-letf (((symbol-function 'agent-log--conversation-text-from-file)
                 (lambda (&rest _)
                   (error "currentness check should not parse JSONL"))))
        (should (null (agent-log--sessions-needing-summary
                       (list session) index)))))))

(ert-deftest agent-log-test-sessions-needing-summary/missing-hash-stale ()
  "Treats legacy summaries without a conversation hash as stale."
  (agent-log-test--with-temp-dir
    (let* ((jsonl-content "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n")
           (jsonl-path (agent-log-test--write-file "s1.jsonl" jsonl-content))
           (sessions (list (list "s1" :file jsonl-path
                                 :backend agent-log-test--claude-backend)))
           (index (make-hash-table :test #'equal)))
      (puthash "s1" (list :summary-oneline "A") index)
      (should (= (length (agent-log--sessions-needing-summary sessions index)) 1)))))

(ert-deftest agent-log-test-sessions-needing-summary/no-hash-preserved-stale ()
  "Treats no-hash legacy summaries as stale even if preservation was stamped."
  (agent-log-test--with-temp-dir
    (let* ((jsonl-content "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n")
           (jsonl-path (agent-log-test--write-file "s1.jsonl" jsonl-content))
           (session (list "s1" :file jsonl-path
                          :backend agent-log-test--claude-backend))
           (index (make-hash-table :test #'equal)))
      (pcase-let ((`(,size . ,mtime)
                   (agent-log--session-jsonl-state (cdr session))))
        (puthash "s1" (list :summary-oneline "A"
                            :summary-legacy-preserved t
                            :summary-jsonl-size size
                            :summary-jsonl-mtime mtime)
                 index))
      (should (= (length (agent-log--sessions-needing-summary
                          (list session) index))
                 1)))))

(ert-deftest agent-log-test-sessions-needing-summary/stale-file-state-usable ()
  "Keeps hash-versioned summaries out of archive-wide pending work.
The archive queue is intentionally cheap: a size/mtime mismatch may be
a metadata-only rewrite, such as `move-session-log', and should not
inflate the pending summary count."
  (agent-log-test--with-temp-dir
    (let* ((old-content "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n")
           (new-content (concat old-content
                                "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"new work\"}]}}\n"))
           (jsonl-path (agent-log-test--write-file "s1.jsonl" old-content))
           (session (list "s1" :file jsonl-path
                          :backend agent-log-test--claude-backend))
           (old-entry (agent-log-test--summary-entry (cdr session) "A"))
           (index (make-hash-table :test #'equal)))
      (agent-log-test--write-file "s1.jsonl" new-content)
      (puthash "s1" old-entry index)
      (should (null (agent-log--sessions-needing-summary
                     (list session) index))))))

(ert-deftest agent-log-test-upgrade-summary-index/v1-current ()
  "Upgrades a matching v1 summary instead of re-summarizing it."
  (agent-log-test--with-temp-dir
    (let* ((content "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n")
           (jsonl-path (agent-log-test--write-file "s1.jsonl" content))
           (session (list "s1" :file jsonl-path
                          :backend agent-log-test--claude-backend))
           (index (make-hash-table :test #'equal))
           (agent-log-rendered-directory agent-log-test--dir))
      (puthash "s1" (agent-log-test--legacy-summary-entry
                     (cdr session) "A")
               index)
      (should (= (agent-log--upgrade-summary-index (list session) index) 1))
      (let ((entry (gethash "s1" index)))
        (should (agent-log--session-summary-current-p session entry))
        (should-not (plist-get entry :summary-legacy-preserved))
        (should (agent-log--summary-hash-current-version-p
                 (plist-get entry :summary-conversation-hash)))
        (should (plist-member entry :summary-jsonl-size))
        (should (plist-member entry :summary-jsonl-mtime)))
      (should (null (agent-log--sessions-needing-summary
                     (list session) index))))))

(ert-deftest agent-log-test-upgrade-summary-index/v1-full-parser-fallback ()
  "Upgrades v1 summaries when fast extraction cannot prove currentness."
  (agent-log-test--with-temp-dir
    (let* ((content "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n")
           (jsonl-path (agent-log-test--write-file "s1.jsonl" content))
           (session (list "s1" :file jsonl-path
                          :backend agent-log-test--claude-backend))
           (index (make-hash-table :test #'equal))
           (agent-log-rendered-directory agent-log-test--dir))
      (puthash "s1" (agent-log-test--legacy-summary-entry
                     (cdr session) "A")
               index)
      (cl-letf (((symbol-function 'agent-log--conversation-text-from-file)
                 (lambda (&rest _) "")))
        (should (= (agent-log--upgrade-summary-index (list session) index)
                   1)))
      (let ((entry (gethash "s1" index)))
        (should (agent-log--session-summary-current-p session entry))
        (should (agent-log--summary-hash-current-version-p
                 (plist-get entry :summary-conversation-hash)))))))

(ert-deftest agent-log-test-upgrade-summary-index/v2-stale-file-state-current ()
  "Refreshes matching v2 summaries when only file-state metadata is stale."
  (agent-log-test--with-temp-dir
    (let* ((content "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n")
           (jsonl-path (agent-log-test--write-file "s1.jsonl" content))
           (session (list "s1" :file jsonl-path
                          :backend agent-log-test--claude-backend))
           (index (make-hash-table :test #'equal))
           (agent-log-rendered-directory agent-log-test--dir)
           (entry (agent-log-test--summary-entry (cdr session) "A")))
      (plist-put entry :summary-jsonl-size -1)
      (puthash "s1" entry index)
      (should (= (agent-log--upgrade-summary-index (list session) index) 1))
      (let ((updated (gethash "s1" index)))
        (should (equal (plist-get updated :summary-oneline) "A"))
        (should (agent-log--session-summary-current-p session updated))))))

(ert-deftest agent-log-test-upgrade-summary-index/v2-changed-conversation-stale ()
  "Does not refresh v2 summaries when the conversation hash changed.
The strict per-session predicate still sees the entry as stale, but the
archive-wide queue keeps hash-versioned summaries usable without
rereading every transcript."
  (agent-log-test--with-temp-dir
    (let* ((old-content "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n")
           (new-content (concat old-content
                                "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"new work\"}]}}\n"))
           (jsonl-path (agent-log-test--write-file "s1.jsonl" old-content))
           (session (list "s1" :file jsonl-path
                          :backend agent-log-test--claude-backend))
           (index (make-hash-table :test #'equal))
           (agent-log-rendered-directory agent-log-test--dir)
           (entry (agent-log-test--summary-entry (cdr session) "A")))
      (agent-log-test--write-file "s1.jsonl" new-content)
      (puthash "s1" entry index)
      (should (= (agent-log--upgrade-summary-index (list session) index) 0))
      (should-not (agent-log--session-summary-current-p
                   session (gethash "s1" index)))
      (should (agent-log--session-summary-usable-p (gethash "s1" index)))
      (should (null (agent-log--sessions-needing-summary
                     (list session) index))))))

(ert-deftest agent-log-test-session-needs-summary/resumed-tail-beyond-limit ()
  "Detects resumed work appended beyond the summary prompt limit."
  (agent-log-test--with-temp-dir
    (let* ((agent-log-summary-max-content-length 80)
           (old-content
            (concat
             "{\"type\":\"user\",\"message\":{\"role\":\"user\","
             "\"content\":\""
             (make-string 200 ?a)
             "\"}}\n"))
           (new-content
            (concat
             old-content
             "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\","
             "\"content\":[{\"type\":\"text\",\"text\":\"resumed tail work\"}]}}\n"))
           (jsonl-path (agent-log-test--write-file "s1.jsonl" old-content))
           (session (list "s1" :file jsonl-path
                          :backend agent-log-test--claude-backend))
           (index (make-hash-table :test #'equal))
           (agent-log-rendered-directory agent-log-test--dir)
           (entry (agent-log-test--summary-entry (cdr session) "A")))
      (agent-log-test--write-file "s1.jsonl" new-content)
      (puthash "s1" entry index)
      (agent-log--write-index index)
      (should (agent-log--session-needs-summary-p session)))))

(ert-deftest agent-log-test-upgrade-summary-index/v2-empty-sentinel-current ()
  "Refreshes matching empty-session sentinels when file-state metadata is stale."
  (agent-log-test--with-temp-dir
    (let* ((jsonl-path (agent-log-test--write-file "s1.jsonl" ""))
           (session (list "s1" :file jsonl-path
                          :backend agent-log-test--claude-backend))
           (index (make-hash-table :test #'equal))
           (agent-log-rendered-directory agent-log-test--dir)
           (entry (agent-log-test--summary-entry
                   (cdr session) agent-log--no-conversation-sentinel)))
      (plist-put entry :summary-jsonl-size -1)
      (puthash "s1" entry index)
      (should (= (agent-log--upgrade-summary-index (list session) index) 1))
      (let ((updated (gethash "s1" index)))
        (should (equal (plist-get updated :summary-oneline)
                       agent-log--no-conversation-sentinel))
        (should (agent-log--session-summary-current-p session updated))))))

(ert-deftest agent-log-test-upgrade-summary-index/no-hash-stale ()
  "Leaves no-hash legacy summaries stale so they are refreshed once."
  (agent-log-test--with-temp-dir
    (let* ((content "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n")
           (jsonl-path (agent-log-test--write-file "s1.jsonl" content))
           (session (list "s1" :file jsonl-path
                          :backend agent-log-test--claude-backend))
           (index (make-hash-table :test #'equal))
           (agent-log-rendered-directory agent-log-test--dir))
      (puthash "s1" (list :summary "A" :summary-oneline "A") index)
      (cl-letf (((symbol-function 'agent-log--conversation-text-from-file)
                 (lambda (&rest _)
                   (error "legacy preservation should not parse JSONL")))
                ((symbol-function 'agent-log--parse-and-normalize)
                 (lambda (&rest _)
                   (error "legacy preservation should not use full parser"))))
        (should (= (agent-log--upgrade-summary-index (list session) index)
                   0)))
      (let ((entry (gethash "s1" index)))
        (should (equal (plist-get entry :summary-oneline) "A"))
        (should-not (plist-get entry :summary-legacy-preserved))
        (should-not (agent-log--session-summary-current-p session entry))
        (should (= (length (agent-log--sessions-needing-summary
                            (list session) index))
                   1))))))

(ert-deftest agent-log-test-upgrade-summary-index/upgraded-change-stale ()
  "Does not re-stamp upgraded summaries after the file changes.
The strict per-session predicate still sees the entry as stale, but the
archive-wide queue keeps hash-versioned summaries usable without
rereading every transcript."
  (agent-log-test--with-temp-dir
    (let* ((old-content "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n")
           (new-content (concat old-content
                                "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"new work\"}]}}\n"))
           (jsonl-path (agent-log-test--write-file "s1.jsonl" old-content))
           (session (list "s1" :file jsonl-path
                          :backend agent-log-test--claude-backend))
           (index (make-hash-table :test #'equal))
           (agent-log-rendered-directory agent-log-test--dir))
      (puthash "s1" (agent-log-test--legacy-summary-entry
                     (cdr session) "A")
               index)
      (should (= (agent-log--upgrade-summary-index (list session) index) 1))
      (agent-log-test--write-file "s1.jsonl" new-content)
      (should (= (agent-log--upgrade-summary-index (list session) index) 0))
      (should-not (agent-log--session-summary-current-p
                   session (gethash "s1" index)))
      (should (agent-log--session-summary-usable-p (gethash "s1" index)))
      (should (null (agent-log--sessions-needing-summary
                     (list session) index))))))

(ert-deftest agent-log-test-summarize-next/preserves-v1-summary ()
  "Upgrades matching v1 summaries inside the timer-driven worker."
  (agent-log-test--with-temp-dir
    (let* ((content "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n")
           (jsonl-path (agent-log-test--write-file "s1.jsonl" content))
           (session (list "s1" :file jsonl-path
                          :backend agent-log-test--claude-backend))
           (agent-log-rendered-directory agent-log-test--dir)
           (index (make-hash-table :test #'equal)))
      (puthash "s1" (agent-log-test--legacy-summary-entry
                     (cdr session) "A")
               index)
      (agent-log--write-index index)
      (unwind-protect
          (let ((agent-log--summarize-active t)
                (agent-log--summarize-generation 7))
            (cl-letf (((symbol-function 'agent-log--summarize-one)
                       (lambda (&rest _)
                         (error "legacy summary should be preserved"))))
              (agent-log--summarize-next (list session) 0 1 7))
            (let ((entry (gethash "s1" (agent-log--read-index))))
              (should (equal (plist-get entry :summary-oneline) "A"))
              (should (agent-log--session-summary-current-p session entry))))
        (setq agent-log--summarize-active nil)))))

(ert-deftest agent-log-test-summarize-next/preserves-v2-summary ()
  "Preserves matching v2 summaries when only file-state metadata is stale."
  (agent-log-test--with-temp-dir
    (let* ((content "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n")
           (jsonl-path (agent-log-test--write-file "s1.jsonl" content))
           (session (list "s1" :file jsonl-path
                          :backend agent-log-test--claude-backend))
           (agent-log-rendered-directory agent-log-test--dir)
           (entry (agent-log-test--summary-entry (cdr session) "A"))
           (index (make-hash-table :test #'equal)))
      (plist-put entry :summary-jsonl-size 0)
      (puthash "s1" entry index)
      (agent-log--write-index index)
      (unwind-protect
          (let ((agent-log--summarize-active t)
                (agent-log--summarize-generation 7))
            (cl-letf (((symbol-function 'agent-log--summarize-one)
                       (lambda (&rest _)
                         (error "matching summary should be preserved"))))
              (agent-log--summarize-next (list session) 0 1 7))
            (let ((updated (gethash "s1" (agent-log--read-index))))
              (should (equal (plist-get updated :summary-oneline) "A"))
              (should (agent-log--session-summary-current-p session updated))))
        (setq agent-log--summarize-active nil)))))

(ert-deftest agent-log-test-summarize-sessions/startup-does-not-upgrade-v1 ()
  "Does not refresh stale summaries synchronously before scheduling work."
  (agent-log-test--with-temp-dir
    (let* ((content "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n")
           (jsonl-path (agent-log-test--write-file "s1.jsonl" content))
           (session (list "s1" :file jsonl-path
                          :backend agent-log-test--claude-backend))
           (agent-log-rendered-directory agent-log-test--dir)
           (index (make-hash-table :test #'equal))
           (orig-require (symbol-function 'require))
           (agent-log--summarize-active nil)
           scheduled)
      (puthash "s1" (agent-log-test--legacy-summary-entry
                     (cdr session) "A")
               index)
      (agent-log--write-index index)
      (cl-letf (((symbol-function 'require)
                 (lambda (feature &optional filename noerror)
                   (if (eq feature 'gptel)
                       t
                     (funcall orig-require feature filename noerror))))
                ((symbol-function 'agent-log--read-all-sessions)
                 (lambda () (list session)))
                ((symbol-function 'agent-log--upgrade-summary-index)
                 (lambda (&rest _)
                   (error "startup should not parse session transcripts")))
                ((symbol-function 'run-with-timer)
                 (lambda (&rest args)
                   (setq scheduled args))))
        (agent-log-summarize-sessions)
        (should scheduled)
        (should (= (nth 5 scheduled) 1))))))

(ert-deftest agent-log-test-summarize-sessions/startup-does-not-refresh-v2 ()
  "Does not rehash or schedule usable stale-file-state v2 summaries."
  (agent-log-test--with-temp-dir
    (let* ((content "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n")
           (jsonl-path (agent-log-test--write-file "s1.jsonl" content))
           (session (list "s1" :file jsonl-path
                          :backend agent-log-test--claude-backend))
           (agent-log-rendered-directory agent-log-test--dir)
           (index (make-hash-table :test #'equal))
           (orig-require (symbol-function 'require))
           (agent-log--summarize-active nil)
           (entry (agent-log-test--summary-entry (cdr session) "A"))
           scheduled)
      (plist-put entry :summary-jsonl-size -1)
      (puthash "s1" entry index)
      (agent-log--write-index index)
      (cl-letf (((symbol-function 'require)
                 (lambda (feature &optional filename noerror)
                   (if (eq feature 'gptel)
                       t
                     (funcall orig-require feature filename noerror))))
                ((symbol-function 'agent-log--read-all-sessions)
                 (lambda () (list session)))
                ((symbol-function 'agent-log--upgrade-summary-index)
                 (lambda (&rest _)
                   (error "startup should not parse session transcripts")))
                ((symbol-function 'run-with-timer)
                 (lambda (&rest args)
                   (setq scheduled args))))
        (agent-log-summarize-sessions)
        (should-not scheduled)
        (should (agent-log--session-summary-usable-p
                 (gethash "s1" (agent-log--read-index))))
        (should-not (agent-log--session-summary-current-p
                     session (gethash "s1" (agent-log--read-index))))))))

(ert-deftest agent-log-test-summarize-sessions/no-hash-startup-stays-pending ()
  "Does not drop no-hash legacy summaries from the pending queue."
  (agent-log-test--with-temp-dir
    (let* ((content "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n")
           (jsonl-path (agent-log-test--write-file "s1.jsonl" content))
           (session (list "s1" :file jsonl-path
                          :backend agent-log-test--claude-backend))
           (agent-log-rendered-directory agent-log-test--dir)
           (index (make-hash-table :test #'equal))
           (orig-require (symbol-function 'require))
           scheduled)
      (puthash "s1" (list :summary "A" :summary-oneline "A") index)
      (agent-log--write-index index)
      (cl-letf (((symbol-function 'require)
                 (lambda (feature &optional filename noerror)
                   (if (eq feature 'gptel)
                       t
                     (funcall orig-require feature filename noerror))))
                ((symbol-function 'agent-log--read-all-sessions)
                 (lambda () (list session)))
                ((symbol-function 'run-with-timer)
                 (lambda (&rest args)
                   (setq scheduled args))))
        (agent-log-summarize-sessions)
        (should scheduled)
        (should (= (nth 5 scheduled) 1))
        (should-not (agent-log--session-summary-current-p
                     session (gethash "s1" (agent-log--read-index))))))))

(ert-deftest agent-log-test-summarize-sessions/start-message-shows-archive-total ()
  "Reports pending updates separately from the archive size."
  (let ((sessions (list (list "s1") (list "s2") (list "s3")))
        (index (make-hash-table :test #'equal))
        (messages nil)
        (scheduled nil)
        (orig-require (symbol-function 'require))
        (agent-log--summarize-active nil)
        (agent-log--summarize-archive-total nil))
    (cl-letf (((symbol-function 'require)
               (lambda (feature &optional filename noerror)
                 (if (eq feature 'gptel)
                     t
                   (funcall orig-require feature filename noerror))))
              ((symbol-function 'agent-log--read-all-sessions)
               (lambda () sessions))
              ((symbol-function 'agent-log--read-index)
               (lambda () index))
              ((symbol-function 'agent-log--upgrade-summary-index)
               (lambda (&rest _) 0))
              ((symbol-function 'agent-log--sessions-needing-summary)
               (lambda (&rest _) (list (car sessions))))
              ((symbol-function 'run-with-timer)
               (lambda (&rest args) (setq scheduled args)))
              ((symbol-function 'message)
               (lambda (format-string &rest args)
                 (push (apply #'format-message format-string args)
                       messages))))
      (agent-log-summarize-sessions)
      (should scheduled)
      (should (= agent-log--summarize-archive-total 3))
      (should (string-match-p
               "1 pending summary update.*3 discovered session"
               (car messages))))))

(ert-deftest agent-log-test-auto-session-end-actions/targets-single-session ()
  "Auto session-end actions spawn a worker only for the identified session."
  (agent-log-test--with-temp-dir
    (let* ((agent-log--summary-workers (make-hash-table :test #'equal))
           (jsonl-path (agent-log-test--write-file
                        "s1.jsonl"
                        "{\"type\":\"user\",\"timestamp\":\"2023-11-14T12:00:00Z\",\"message\":{\"role\":\"user\",\"content\":\"hi\"}}\n"))
           command
           (agent-log-auto-sync-sessions nil)
           (agent-log-auto-summarize-sessions t)
           (agent-log-auto-rename-sessions t)
           (agent-log--summarize-active nil)
           (agent-log--summarize-blocked-reason nil))
      (cl-letf (((symbol-function 'agent-log--read-all-sessions)
                 (lambda ()
                   (ert-fail "automatic session-end action scanned archive")))
                ((symbol-function 'agent-log--find-session-file-any)
                 (lambda (sid)
                   (and (equal sid "s1") jsonl-path)))
                ((symbol-function 'agent-log--backend-for-file)
                 (lambda (&rest _) nil))
                ((symbol-function 'make-process)
                 (lambda (&rest args)
                   (setq command (plist-get args :command))
                   (make-symbol "process")))
                ((symbol-function 'agent-log--summary-worker-key)
                 (lambda () nil))
                ((symbol-function 'process-send-string) #'ignore))
        (unwind-protect
            (progn
              (agent-log--auto-session-end-actions "s1")
              (should command)
              (should (member "--quick" command))
              (should (member "--batch" command))
              (let* ((state-file (cadr (member "--load" command)))
                     (state (and state-file
                                 (file-exists-p state-file)
                                 (with-temp-buffer
                                   (insert-file-contents state-file)
                                   (buffer-string)))))
                (should state)
                (should (string-match-p
                         "agent-log--batch-summarize-session \"s1\""
                         state))
                (should (string-match-p
                         "agent-log-auto-rename-sessions t"
                         state))
                (should-not (string-match-p "\"s2\"" state))))
          (when-let* ((state-file (cadr (member "--load" command))))
            (when (file-exists-p state-file)
              (delete-file state-file))))))))

(ert-deftest agent-log-test-auto-session-end-actions/unresolved-skips-archive ()
  "Unresolved automatic events skip quietly without archive-wide work."
  (let ((agent-log-auto-sync-sessions t)
        (agent-log-auto-summarize-sessions t)
        called
        messages)
    (cl-letf (((symbol-function 'agent-log-sync-sessions)
               (lambda (&rest _) (setq called 'sync)))
              ((symbol-function 'agent-log-summarize-sessions)
               (lambda (&rest _) (setq called 'summary)))
              ((symbol-function 'message)
               (lambda (&rest args) (push args messages))))
      (agent-log--auto-session-end-actions nil)
      (should-not called)
      (should-not messages))))

(ert-deftest agent-log-test-session-from-id-fast/derives-render-metadata ()
  "Fast session lookup returns metadata rich enough for rendering."
  (agent-log-test--with-temp-dir
    (let ((jsonl-path
           (agent-log-test--write-file
            "session.jsonl"
            (concat
             "{\"type\":\"progress\",\"cwd\":\"/Users/me/project\",\"timestamp\":\"2026-06-04T07:21:52Z\"}\n"
             "{\"type\":\"user\",\"timestamp\":\"2026-06-04T07:21:52Z\",\"message\":{\"role\":\"user\",\"content\":\"Hello project\"}}\n"))))
      (cl-letf (((symbol-function 'agent-log--find-session-file-any)
                 (lambda (sid)
                   (and (equal sid "s1") jsonl-path)))
                ((symbol-function 'agent-log--backend-for-file)
                 (lambda (&rest _) agent-log-test--claude-backend)))
        (let ((session (agent-log--session-from-id-fast "s1")))
          (should (equal (car session) "s1"))
          (should (equal (plist-get (cdr session) :project)
                         "/Users/me/project"))
          (should (equal (plist-get (cdr session) :display)
                         "Hello project"))
          (should (numberp (plist-get (cdr session) :timestamp))))))))

(ert-deftest agent-log-test-session-from-id-fast/large-file-parses-head-only ()
  "Fast session lookup on a large file parses only its head."
  (agent-log-test--with-temp-dir
    (let* ((agent-log--metadata-head-bytes 400)
           (jsonl-path
            (agent-log-test--write-file
             "session.jsonl"
             (concat
              "{\"type\":\"progress\",\"cwd\":\"/Users/me/project\",\"timestamp\":\"2026-06-04T07:21:52Z\"}\n"
              "{\"type\":\"user\",\"timestamp\":\"2026-06-04T07:21:52Z\",\"message\":{\"role\":\"user\",\"content\":\"Hello project\"}}\n"
              (mapconcat
               (lambda (_)
                 "{\"type\":\"assistant\",\"timestamp\":\"2026-06-04T07:22:00Z\",\"message\":{\"role\":\"assistant\",\"content\":\"filler\"}}\n")
               (number-sequence 1 50) "")))))
      (cl-letf (((symbol-function 'agent-log--find-session-file-any)
                 (lambda (_sid) jsonl-path))
                ((symbol-function 'agent-log--backend-for-file)
                 (lambda (&rest _) agent-log-test--claude-backend))
                ((symbol-function 'agent-log--parse-and-normalize)
                 (lambda (&rest _) (error "Whole file parsed"))))
        (let ((session (agent-log--session-from-id-fast "s1")))
          (should (equal (plist-get (cdr session) :project)
                         "/Users/me/project"))
          (should (equal (plist-get (cdr session) :display)
                         "Hello project"))
          (should (numberp (plist-get (cdr session) :timestamp))))))))

(ert-deftest agent-log-test-session-from-id-fast/head-without-user-text-parses-whole-file ()
  "Fast session lookup parses the whole file when its head lacks user text."
  (agent-log-test--with-temp-dir
    (let* ((agent-log--metadata-head-bytes 200)
           (jsonl-path
            (agent-log-test--write-file
             "session.jsonl"
             (concat
              (mapconcat
               (lambda (_)
                 "{\"type\":\"system\",\"timestamp\":\"2026-06-04T07:21:00Z\"}\n")
               (number-sequence 1 10) "")
              "{\"type\":\"user\",\"timestamp\":\"2026-06-04T07:21:52Z\",\"message\":{\"role\":\"user\",\"content\":\"Late hello\"}}\n"))))
      (cl-letf (((symbol-function 'agent-log--find-session-file-any)
                 (lambda (_sid) jsonl-path))
                ((symbol-function 'agent-log--backend-for-file)
                 (lambda (&rest _) agent-log-test--claude-backend)))
        (should (equal (plist-get (cdr (agent-log--session-from-id-fast "s1"))
                                  :display)
                       "Late hello"))))))

(ert-deftest agent-log-test-auto-summary-sweep/spawns-background-worker ()
  "Automatic backlog sweeps start a batch worker, not a live archive scan."
  (let* ((agent-log--summary-workers (make-hash-table :test #'equal))
         (agent-log-auto-summarize-sessions t)
         (agent-log-auto-summarize-sweep-limit 7)
         (agent-log--summarize-active nil)
         (agent-log--summarize-blocked-reason nil)
         (orig-require (symbol-function 'require))
         command
         stdin)
    (cl-letf (((symbol-function 'require)
               (lambda (feature &optional filename noerror)
                 (if (eq feature 'gptel)
                     t
                   (funcall orig-require feature filename noerror))))
              ((symbol-function 'agent-log--read-all-sessions)
               (lambda ()
                 (ert-fail "automatic sweep scanned archive in live Emacs")))
              ((symbol-function 'make-process)
               (lambda (&rest args)
                 (setq command (plist-get args :command))
                 (make-symbol "process")))
              ((symbol-function 'agent-log--summary-worker-key)
               (lambda () "secret-key"))
              ((symbol-function 'process-send-string)
               (lambda (_process string) (setq stdin string))))
      (unwind-protect
          (progn
            (agent-log--auto-summary-sweep)
            (should command)
            (should (member "--quick" command))
            (should (member "--batch" command))
            (let* ((state-file (cadr (member "--load" command)))
                   (state (and state-file
                               (file-exists-p state-file)
                               (with-temp-buffer
                                 (insert-file-contents state-file)
                                 (buffer-string)))))
              (should state)
              (should (string-match-p
                       "agent-log--batch-summarize-pending 7"
                       state))
              (should (equal stdin "secret-key\n"))
              (should-not (string-match-p "secret-key" state))))
        (when-let* ((state-file (cadr (member "--load" command))))
          (when (file-exists-p state-file)
            (delete-file state-file)))))))

(ert-deftest agent-log-test-auto-summary-sweep-timer/repairs-triggered-timer ()
  "Repairs a sweep timer that is present but no longer able to fire."
  (let ((old-timer (run-at-time 3600 nil #'ignore))
        (agent-log--auto-summary-sweep-timer nil)
        (agent-log-auto-summarize-sessions t)
        (agent-log-auto-summarize-sweep-interval 900)
        new-timer)
    (unwind-protect
        (progn
          (setq agent-log--auto-summary-sweep-timer old-timer)
          (setf (timer--triggered old-timer) t)
          (cl-letf (((symbol-function 'run-at-time)
                     (lambda (time repeat function &rest args)
                       (setq new-timer (list time repeat function args)))))
            (agent-log--ensure-auto-summary-sweep-timer)
            (should (equal new-timer
                           (list 900 nil
                                 #'agent-log--auto-summary-sweep-timer-fired
                                 nil)))
            (should (equal agent-log--auto-summary-sweep-timer
                           new-timer))
            (should-not (memq old-timer timer-list))))
      (when (timerp old-timer)
        (cancel-timer old-timer)))))

(ert-deftest agent-log-test-auto-summary-sweep-timer/fired-reschedules ()
  "Reschedules automatic sweeps after the current one fires."
  (let ((agent-log-auto-summarize-sessions t)
        (agent-log-auto-summarize-sweep-interval 900)
        (agent-log--auto-summary-sweep-timer 'old)
        fired
        scheduled)
    (cl-letf (((symbol-function 'agent-log--auto-summary-sweep)
               (lambda () (setq fired t)))
              ((symbol-function 'run-at-time)
               (lambda (time repeat function &rest args)
                 (setq scheduled (list time repeat function args)))))
      (agent-log--auto-summary-sweep-timer-fired)
      (should fired)
      (should (equal scheduled
                     (list 900 nil
                           #'agent-log--auto-summary-sweep-timer-fired
                           nil)))
      (should (equal agent-log--auto-summary-sweep-timer scheduled)))))

(ert-deftest agent-log-test-auto-summary-sweep/skips-duplicate-worker ()
  "Automatic backlog sweeps do not start overlapping sweep workers."
  (let ((agent-log--summary-workers (make-hash-table :test #'equal)))
    (puthash :sweep (cons 'process "/tmp/state.el")
             agent-log--summary-workers)
    (cl-letf (((symbol-function 'make-process)
               (lambda (&rest _)
                 (ert-fail "duplicate sweep worker started"))))
      (agent-log--spawn-summary-sweep-worker 5))))

(ert-deftest agent-log-test-batch-summarize-pending/limits-work ()
  "Batch backlog workers summarize only a bounded pending batch."
  (let* ((sessions (list (list "s1") (list "s2") (list "s3")))
         (index (make-hash-table :test #'equal))
         (orig-require (symbol-function 'require))
         captured)
    (cl-letf (((symbol-function 'require)
               (lambda (feature &optional filename noerror)
                 (if (eq feature 'gptel)
                     t
                   (funcall orig-require feature filename noerror))))
              ((symbol-function 'agent-log--read-all-sessions)
               (lambda () sessions))
              ((symbol-function 'agent-log--read-index)
               (lambda () index))
              ((symbol-function 'agent-log--sessions-needing-summary)
               (lambda (&rest _) sessions))
              ((symbol-function 'run-with-timer)
               (lambda (_secs _repeat fn &rest args)
                 (setq captured (cons fn args))
                 (setq agent-log--summarize-active nil))))
      (agent-log--batch-summarize-pending 2)
      (should (eq (car captured) #'agent-log--summarize-next))
      (should (= (length (cadr captured)) 2))
      (should (= (nth 3 captured) 2)))))

(ert-deftest agent-log-test-batch-summarize-pending/targets-session-ids ()
  "Batch backlog workers can prioritize a concrete set of session IDs."
  (let* ((sessions (list (list "s1") (list "s2") (list "s3")))
         (index (make-hash-table :test #'equal))
         (orig-require (symbol-function 'require))
         captured)
    (cl-letf (((symbol-function 'require)
               (lambda (feature &optional filename noerror)
                 (if (eq feature 'gptel)
                     t
                   (funcall orig-require feature filename noerror))))
              ((symbol-function 'agent-log--read-all-sessions)
               (lambda () sessions))
              ((symbol-function 'agent-log--read-index)
               (lambda () index))
              ((symbol-function 'agent-log--active-backend-instances)
               (lambda () nil))
              ((symbol-function 'run-with-timer)
               (lambda (_secs _repeat fn &rest args)
                 (setq captured (cons fn args))
                 (setq agent-log--summarize-active nil))))
      (agent-log--batch-summarize-pending 5 '("s3" "s1"))
      (should (eq (car captured) #'agent-log--summarize-next))
      (should (equal (mapcar #'car (cadr captured)) '("s3" "s1")))
      (should (= (nth 3 captured) 2)))))

(ert-deftest agent-log-test-summary-worker-restore-backend/gives-key-to-summary-backend ()
  "A worker gives the key read from stdin only to the summary backend."
  (let (made)
    (cl-letf (((symbol-function 'agent-log--summary-worker-require-backend)
               #'ignore)
              ((symbol-function 'gptel-make-openai)
               (lambda (name &rest args) (push (cons name args) made))))
      (agent-log--summary-worker-restore-backend
       '(gptel-openai "summary" :host "a") "summary" "secret")
      (agent-log--summary-worker-restore-backend
       '(gptel-openai "other" :host "b") "summary" "secret")
      (should (equal (plist-get (cdr (assoc "summary" made)) :key) "secret"))
      (should-not (plist-member (cdr (assoc "other" made)) :key)))))

(ert-deftest agent-log-test-batch-summarize-pending/failure-exits-nonzero ()
  "A batch worker whose summaries failed exits with a non-zero status."
  (let* ((sessions (list (list "s1")))
         (index (make-hash-table :test #'equal))
         (orig-require (symbol-function 'require))
         exit-code)
    (cl-letf (((symbol-function 'require)
               (lambda (feature &optional filename noerror)
                 (if (eq feature 'gptel)
                     t
                   (funcall orig-require feature filename noerror))))
              ((symbol-function 'agent-log--read-all-sessions)
               (lambda () sessions))
              ((symbol-function 'agent-log--read-index)
               (lambda () index))
              ((symbol-function 'agent-log--sessions-needing-summary)
               (lambda (&rest _) sessions))
              ((symbol-function 'run-with-timer)
               (lambda (&rest _)
                 (cl-incf agent-log--summarize-failures)
                 (setq agent-log--summarize-active nil)))
              ((symbol-function 'kill-emacs)
               (lambda (&optional arg) (setq exit-code arg))))
      (agent-log--batch-summarize-pending 1)
      (should (eql exit-code 1)))))

(ert-deftest agent-log-test-update-session-end-hook/adds-codex-hook ()
  "Installs the Codex event handler when automatic actions are enabled."
  (let ((codex-event-hook nil)
        (claude-code-event-hook nil)
        (agent-log-auto-sync-sessions nil)
        (agent-log-auto-summarize-sessions t))
    (agent-log--update-session-end-hook)
    (should (memq #'agent-log-codex--session-end-handler codex-event-hook))))

(ert-deftest agent-log-test-update-session-end-hook/adds-codex-identity-hook ()
  "Auto session-end setup must also record Codex session IDs.
If another package has reset `codex-event-hook', installing only the
Stop handler leaves automatic summaries unable to resolve the stopped
session."
  (let ((codex-event-hook '(agent-codex--handle-notification))
        (codex-start-hook nil)
        (claude-code-event-hook nil)
        (agent-log-auto-sync-sessions nil)
        (agent-log-auto-summarize-sessions t))
    (agent-log--update-session-end-hook)
    (should (memq #'agent-log-codex--session-event-handler
                  codex-event-hook))
    (should (memq #'agent-log-codex--session-end-handler
                  codex-event-hook))
    (should (memq #'agent-log-codex--clear-buffer-session
                  codex-start-hook))))

(ert-deftest agent-log-test-codex-session-id-from-event ()
  "Resolves a Codex Stop event buffer to its session ID."
  (let ((file "/tmp/rollout-2026-05-10-12345678-1234-1234-1234-123456789abc.jsonl"))
    (with-temp-buffer
      (rename-buffer " *agent-log-codex-test*" t)
      (cl-letf (((symbol-function 'agent-log-codex--buffer-session-file)
                 (lambda (&rest _) file))
                ((symbol-function 'agent-log--read-sessions)
                 (lambda (&rest _) nil)))
        (should (equal
                 (agent-log-codex--session-id-from-event
                  (list :type "Stop" :buffer-name (buffer-name)))
                 "12345678-1234-1234-1234-123456789abc"))))))

(ert-deftest agent-log-test-summarize-one/progress-message-shows-archive-total ()
  "Reports pending progress without implying it is the archive size."
  (let ((messages nil)
        (requested nil)
        (agent-log--summarize-archive-total 2571))
    (cl-letf (((symbol-function 'agent-log--resolve-summary-backend-and-model)
               (lambda () (cons nil "test-model")))
              ((symbol-function 'gptel-request)
               (lambda (&rest _) (setq requested t)))
              ((symbol-function 'message)
               (lambda (format-string &rest args)
                 (push (apply #'format-message format-string args)
                       messages))))
      (agent-log--summarize-one
       "s1" '(:display "Example session") "User: hello" "hash"
       '(1 . 2) nil 0 20 7)
      (should requested)
      (should (string-match-p
               "pending update 1/20 (archive: 2571 sessions)"
               (car messages))))))

;;;;; Command-line summaries

(defvar agent-log-test--cli-commands nil
  "Commands the fake summary CLIs were started with, latest first.
Each element is (COMMAND . INPUT).")

(defmacro agent-log-test--with-summary-clis (spec &rest body)
  "Run BODY with fake summary command-line tools described by SPEC.
SPEC is an alist from a program name, \"claude\" or \"codex\", to a
plist: `:logged-in', non-nil when its login check succeeds, and
`:reply', the result plist its summary run reports.  A program absent
from SPEC is not installed.  Each started command and its input are
collected in `agent-log-test--cli-commands'."
  (declare (indent 1) (debug t))
  `(let ((agent-log-test--cli-commands nil)
         (agent-log-summary-claude-program "claude")
         (agent-log-summary-codex-program "codex")
         (clis ,spec))
     (cl-letf (((symbol-function 'executable-find)
                (lambda (name &optional _remote)
                  (and (assoc name clis) (concat "/fake/" name))))
               ((symbol-function 'agent-log--summary-cli-start)
                (lambda (command input callback)
                  (push (cons command input) agent-log-test--cli-commands)
                  (let ((props (cdr (assoc (file-name-nondirectory
                                            (car command))
                                           clis))))
                    (funcall callback
                             (if (member (cadr command) '("auth" "login"))
                                 (list :exit (if (plist-get props :logged-in)
                                                 0
                                               1)
                                       :stdout "" :stderr "")
                               (plist-get props :reply))))
                  'process)))
       ,@body)))

(defun agent-log-test--select-summary-cli (method)
  "Return what `agent-log--summary-cli-select' reports for METHOD."
  (let ((agent-log-summary-method method)
        selected)
    (agent-log--summary-cli-select
     (lambda (&rest args) (setq selected args)))
    selected))

(ert-deftest agent-log-test-summary-cli-select/prefers-logged-in-claude ()
  "The agent CLI method uses Claude Code when it is installed and logged in."
  (agent-log-test--with-summary-clis '(("claude" :logged-in t)
                                       ("codex" :logged-in t))
    (should (equal (agent-log-test--select-summary-cli 'agent-cli)
                   '(claude "/fake/claude" nil)))
    (should (equal (mapcar #'car agent-log-test--cli-commands)
                   '(("/fake/claude" "auth" "status"))))))

(ert-deftest agent-log-test-summary-cli-select/falls-back-to-codex ()
  "Codex is used when Claude Code is missing or logged out."
  (dolist (claude '(nil (("claude" :logged-in nil))))
    (agent-log-test--with-summary-clis (append claude
                                               '(("codex" :logged-in t)))
      (should (equal (agent-log-test--select-summary-cli 'agent-cli)
                     '(codex "/fake/codex" nil)))
      (should (equal (caar agent-log-test--cli-commands)
                     '("/fake/codex" "login" "status"))))))

(ert-deftest agent-log-test-summary-cli-select/neither-usable ()
  "With no usable tool, selection gives nothing and says why for each."
  (agent-log-test--with-summary-clis '(("codex" :logged-in nil))
    (pcase-let ((`(,cli ,program ,reason)
                 (agent-log-test--select-summary-cli 'agent-cli)))
      (should-not cli)
      (should-not program)
      (should (equal reason
                     (concat "no agent CLI can generate summaries: "
                             "claude is not installed; codex is not "
                             "logged in (run `codex login')"))))))

(ert-deftest agent-log-test-summary-cli-select/single-tool-method ()
  "The `claude' and `codex' methods never fall back to the other tool."
  (agent-log-test--with-summary-clis '(("claude" :logged-in nil)
                                       ("codex" :logged-in t))
    (should-not (car (agent-log-test--select-summary-cli 'claude)))
    (should (eq (car (agent-log-test--select-summary-cli 'codex)) 'codex))))

(ert-deftest agent-log-test-summary-cli-command/claude ()
  "Claude Code runs Haiku in print mode with the summary system prompt."
  (let ((command (agent-log--summary-cli-command 'claude "/bin/claude")))
    (should (equal (seq-take command 4)
                   '("/bin/claude" "--print" "--model" "haiku")))
    (should (member "--safe-mode" command))
    (should (equal (cadr (member "--tools" command)) ""))
    (should (equal (cadr (member "--system-prompt" command))
                   agent-log--summary-system-message))
    (should (equal (agent-log--summary-cli-input 'claude "PROMPT")
                   "PROMPT"))))

(ert-deftest agent-log-test-summary-cli-command/codex ()
  "Codex runs non-interactively with low effort and an optional model."
  (let* ((agent-log-summary-codex-model nil)
         (command (agent-log--summary-cli-command 'codex "/bin/codex")))
    (should (equal (seq-take command 2) '("/bin/codex" "exec")))
    (should (equal (cadr (member "--config" command))
                   "model_reasoning_effort=\"low\""))
    (should (equal (cadr (member "--sandbox" command)) "read-only"))
    (should-not (member "--model" command))
    (should (equal (car (last command)) "-")))
  (let ((agent-log-summary-codex-model "some-model"))
    (should (equal (cadr (member "--model"
                                 (agent-log--summary-cli-command
                                  'codex "/bin/codex")))
                   "some-model")))
  (let ((input (agent-log--summary-cli-input 'codex "PROMPT")))
    (should (string-prefix-p agent-log--summary-system-message input))
    (should (string-suffix-p "\n\nPROMPT" input))))

(ert-deftest agent-log-test-summary-cli-command/saves-no-transcript ()
  "Summary runs save no transcript, so they cannot become sessions."
  (should (member "--no-session-persistence"
                  (agent-log--summary-cli-command 'claude "claude")))
  (should (member "--ephemeral"
                  (agent-log--summary-cli-command 'codex "codex"))))

(ert-deftest agent-log-test-claude-read-sessions/hides-print-mode-runs ()
  "A transcript left by a `claude -p' run is not listed as a session.
Summary runs save none, but a print-mode transcript records the
\"sdk-cli\" entrypoint, which keeps it out of the list regardless."
  (agent-log-test--with-claude-store
    (agent-log-test--write-transcript
     "-tmp" agent-log-test--uuid-a
     (agent-log-test--transcript-line
      "/tmp" "2026-01-01T00:00:00.000Z"
      (agent-log--build-summary-prompt "User: hello")
      :entrypoint "sdk-cli"))
    (should-not (agent-log-test--listed-ids backend))))

(ert-deftest agent-log-test-summary-cli-response/success-parses-like-gptel ()
  "A run's output is the response, parsed as a gptel reply would be."
  (let* ((json "{\"oneline\":\"Fix the parser\",\"summary\":\"It was fixed.\"}")
         (outcome (agent-log--summary-cli-response
                   'claude (list :exit 0 :stdout (concat "\n" json "\n")
                                 :stderr "Warning: sign-in ends soon"))))
    (should (equal (car outcome) json))
    (should-not (cdr outcome))
    (should (equal (agent-log--parse-summary-response (car outcome))
                   '(:summary "It was fixed." :oneline "Fix the parser"
                     :name nil)))))

(ert-deftest agent-log-test-summary-cli-response/failures ()
  "Non-zero exits, timeouts, empty output and failed starts are failures."
  (let ((agent-log-summary-claude-program "claude")
        (agent-log-summary-cli-timeout 5))
    (pcase-dolist (`(,result ,error)
                   '(((:exit 2 :stdout "" :stderr "boom\nAPI down\n")
                      "claude exited with status 2: API down")
                     ((:exit nil :stdout "{}" :stderr "" :timed-out t)
                      "claude did not finish within 5 seconds")
                     ((:exit 0 :stdout "  \n" :stderr "")
                      "claude returned no output")
                     ((:exit nil :stdout "" :stderr "")
                      "claude did not finish: no error output")))
      (let ((outcome (agent-log--summary-cli-response 'claude result)))
        (should-not (car outcome))
        (should (equal (plist-get (cdr outcome) :error) error))))))

(defun agent-log-test--cli-start-and-wait (command input)
  "Start COMMAND with INPUT as a summary run and return its result plist."
  (let ((deadline (+ (float-time) 10))
        result)
    (agent-log--summary-cli-start command input
                                  (lambda (value) (setq result value)))
    (while (and (not result) (< (float-time) deadline))
      (accept-process-output nil 0.05))
    result))

(defun agent-log-test--summary-cli-leftovers ()
  "Return live summary-run buffers and processes."
  (append
   (seq-filter (lambda (buffer)
                 (string-prefix-p " *agent-log-summary-cli"
                                  (buffer-name buffer)))
               (buffer-list))
   (seq-filter (lambda (process)
                 (string-prefix-p "agent-log-summary-cli"
                                  (process-name process)))
               (process-list))))

(ert-deftest agent-log-test-summary-cli-start/passes-input-and-output ()
  "A run receives its input and reports output, errors and exit status."
  (let ((result (agent-log-test--cli-start-and-wait
                 '("sh" "-c" "cat; echo warning >&2") "héllo")))
    (should (eql (plist-get result :exit) 0))
    (should (equal (plist-get result :stdout) "héllo"))
    (should (string-match-p "warning" (plist-get result :stderr)))
    (should-not (plist-get result :timed-out))
    (should-not (agent-log-test--summary-cli-leftovers))))

(ert-deftest agent-log-test-summary-cli-start/non-zero-exit ()
  "A failing run reports its exit status and standard error."
  (let ((result (agent-log-test--cli-start-and-wait
                 '("sh" "-c" "echo 'not logged in' >&2; exit 3") nil)))
    (should (eql (plist-get result :exit) 3))
    (should (string-match-p "not logged in" (plist-get result :stderr)))))

(ert-deftest agent-log-test-summary-cli-start/timeout ()
  "A run that outlives the timeout is killed and reported as timed out."
  (let* ((agent-log-summary-cli-timeout 0.2)
         (start (float-time))
         (result (agent-log-test--cli-start-and-wait '("sleep" "30") nil)))
    (should (plist-get result :timed-out))
    (should-not (plist-get result :exit))
    (should (< (- (float-time) start) 5))
    (should-not (agent-log-test--summary-cli-leftovers))))

(ert-deftest agent-log-test-summary-cli-start/missing-program ()
  "A program that cannot start still reports a failure to the callback."
  (let ((result (agent-log-test--cli-start-and-wait
                 '("/nonexistent/agent-log-summary-tool") nil)))
    (should-not (plist-get result :exit))
    (should (string-match-p "agent-log-summary-tool"
                            (plist-get result :stderr)))
    (should-not (agent-log-test--summary-cli-leftovers))))

(ert-deftest agent-log-test-summarize-one/cli-stores-summary ()
  "A command-line summary is stored as a gptel one is, then the run goes on."
  (agent-log-test--with-temp-dir
    (let* ((agent-log-rendered-directory agent-log-test--dir)
           (agent-log-summary-method 'agent-cli)
           (agent-log-auto-rename-sessions nil)
           (agent-log--summarize-active t)
           (agent-log--summarize-generation 3)
           (agent-log--summarize-request-id nil)
           (json "{\"oneline\":\"Greet the assistant\",\"summary\":\"The user said hello.\"}")
           next)
      (agent-log--write-index (make-hash-table :test #'equal))
      (agent-log-test--with-summary-clis
          `(("claude" :logged-in t
             :reply (:exit 0 :stdout ,json :stderr "")))
        (cl-letf (((symbol-function 'run-with-timer)
                   (lambda (_secs _repeat fn &rest args)
                     (setq next (cons fn args)))))
          (agent-log--summarize-one
           "s1" '(:display "Example") "User: hello" "hash" '(10 . 20.0)
           (list (list "s1") (list "s2")) 0 2 3))
        (should (equal (cdar agent-log-test--cli-commands)
                       (agent-log--build-summary-prompt "User: hello"))))
      (let ((entry (gethash "s1" (agent-log--read-index))))
        (should (equal (plist-get entry :summary-oneline)
                       "Greet the assistant"))
        (should (equal (plist-get entry :summary) "The user said hello."))
        (should (equal (plist-get entry :summary-conversation-hash) "hash"))
        (should (equal (plist-get entry :summary-jsonl-size) 10)))
      (should (eq (car next) #'agent-log--summarize-next))
      (should (equal (mapcar #'car (cadr next)) '("s2"))))))

(ert-deftest agent-log-test-summarize-next/cli-respects-max-content-length ()
  "The text a command-line run receives is capped like a gptel request."
  (agent-log-test--with-temp-dir
    (let* ((long (make-string 5000 ?x))
           (content (concat "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\""
                            long "\"}}\n"))
           (jsonl-path (agent-log-test--write-file "s1.jsonl" content))
           (session (list "s1" :file jsonl-path
                          :backend agent-log-test--claude-backend))
           (agent-log-rendered-directory agent-log-test--dir)
           (agent-log-summary-method 'claude)
           (agent-log-summary-max-content-length 200)
           (agent-log--summarize-active t)
           (agent-log--summarize-generation 7))
      (agent-log--write-index (make-hash-table :test #'equal))
      (agent-log-test--with-summary-clis
          '(("claude" :logged-in t :reply (:exit 0 :stdout "" :stderr "")))
        (cl-letf (((symbol-function 'run-with-timer) #'ignore))
          (agent-log--summarize-next (list session) 0 1 7))
        (let ((input (cdar agent-log-test--cli-commands)))
          (should (string-prefix-p "Summarize this conversation" input))
          (should (<= (length input)
                      (length (agent-log--build-summary-prompt
                               (make-string 200 ?x))))))))))

(ert-deftest agent-log-test-summarize-one/cli-unavailable-blocks-once ()
  "With no usable tool, the run stops, auto-summaries pause, and why is said once."
  (let ((agent-log-summary-method 'agent-cli)
        (agent-log--summarize-active t)
        (agent-log--summarize-generation 3)
        (agent-log--summarize-request-id nil)
        (agent-log--summarize-blocked-reason nil)
        (agent-log--summarize-consecutive-failures 0)
        (agent-log--summarize-failures 0)
        messages)
    (agent-log-test--with-summary-clis nil
      (cl-letf (((symbol-function 'message)
                 (lambda (format-string &rest args)
                   (push (apply #'format-message format-string args)
                         messages)))
                ((symbol-function 'run-with-timer)
                 (lambda (&rest _) (ert-fail "summary run continued"))))
        (agent-log--summarize-one
         "s1" nil "User: hi" "hash" '(1 . 2)
         (list (list "s1") (list "s2")) 0 2 3)))
    (should-not agent-log--summarize-active)
    (should (string-match-p "claude is not installed; codex is not installed"
                            agent-log--summarize-blocked-reason))
    (should (= 1 (seq-count (lambda (text)
                              (string-match-p "not installed" text))
                            messages)))))

(ert-deftest agent-log-test-summary-method-ready/binds-selected-cli ()
  "Automatic workers start with the method bound to the usable tool."
  (let ((agent-log-summary-method 'agent-cli)
        (agent-log--summarize-blocked-reason nil)
        seen)
    (agent-log-test--with-summary-clis '(("codex" :logged-in t))
      (agent-log--summary-method-ready
       (lambda () (setq seen agent-log-summary-method))))
    (should (eq seen 'codex))
    (should-not agent-log--summarize-blocked-reason)))

(ert-deftest agent-log-test-summary-method-ready/suspends-and-reports-once ()
  "Without a usable tool, automatic summaries pause and say why once."
  (let ((agent-log-summary-method 'agent-cli)
        (agent-log--summarize-blocked-reason nil)
        messages
        called)
    (agent-log-test--with-summary-clis '(("claude" :logged-in nil))
      (cl-letf (((symbol-function 'message)
                 (lambda (format-string &rest args)
                   (push (apply #'format-message format-string args)
                         messages))))
        (dotimes (_ 2)
          (agent-log--summary-method-ready (lambda () (setq called t))))))
    (should-not called)
    (should (string-match-p
             "claude is not logged in (run `claude auth login')"
             agent-log--summarize-blocked-reason))
    (should (= (length messages) 1))))

(ert-deftest agent-log-test-summary-method-ready/gptel-runs-at-once ()
  "The gptel method starts work immediately, without checking any CLI."
  (let ((agent-log-summary-method 'gptel)
        called)
    (cl-letf (((symbol-function 'agent-log--summary-cli-start)
               (lambda (&rest _) (ert-fail "checked a CLI"))))
      (agent-log--summary-method-ready (lambda () (setq called t))))
    (should called)))

(ert-deftest agent-log-test-summary-worker-state/cli-method-skips-gptel ()
  "A command-line worker loads no gptel and receives no API key."
  (let* ((agent-log-summary-method 'claude)
         (file (agent-log--summary-worker-state-file "s1")))
    (unwind-protect
        (let ((state (with-temp-buffer
                       (insert-file-contents file)
                       (buffer-string))))
          (should-not (string-match-p "(require 'gptel)" state))
          (should (string-match-p "agent-log-summary-method 'claude" state))
          (should-not (agent-log--summary-worker-key))
          (should-not (agent-log--require-summary-method)))
      (delete-file file))))

(ert-deftest agent-log-test-summary-worker-state/writes-nothing-to-echo-area ()
  "Writing a state file prints nothing to the echo area.
A stream-less `terpri' printed a lone newline there, which left the
echo area two lines tall."
  (let* ((agent-log-summary-method 'claude)
         (printed nil)
         (file (cl-letf* ((orig (symbol-function 'terpri))
                          ((symbol-function 'terpri)
                           (lambda (&optional stream ensure)
                             (unless (or stream (not (eq standard-output t)))
                               (setq printed t))
                             (funcall orig stream ensure))))
                 (agent-log--summary-worker-state-file "s1"))))
    (unwind-protect
        (progn
          (should-not printed)
          (should (string-suffix-p ")\n" (with-temp-buffer
                                            (insert-file-contents file)
                                            (buffer-string)))))
      (delete-file file))))

(ert-deftest agent-log-test-search/startup-does-not-upgrade-v1 ()
  "Does not refresh legacy summaries synchronously before search."
  (agent-log-test--with-temp-dir
    (let* ((content "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n")
           (jsonl-path (agent-log-test--write-file "s1.jsonl" content))
           (session (list "s1" :file jsonl-path
                          :timestamp 1
                          :project "/tmp/project"
                          :backend agent-log-test--claude-backend))
           (agent-log-rendered-directory agent-log-test--dir)
           (index (make-hash-table :test #'equal))
           (orig-require (symbol-function 'require)))
      (puthash "s1" (agent-log-test--legacy-summary-entry
                     (cdr session) "A")
               index)
      (agent-log--write-index index)
      (cl-letf (((symbol-function 'require)
                 (lambda (feature &optional filename noerror)
                   (if (eq feature 'gptel)
                       t
                     (funcall orig-require feature filename noerror))))
                ((symbol-function 'agent-log--read-all-sessions)
                 (lambda () (list session)))
                ((symbol-function 'agent-log--resolve-search-scope-backend-and-model)
                 (lambda () (cons nil "test-model")))
                ((symbol-function 'gptel-request)
                 (lambda (&rest _)
                   (error "search should not request when no current summaries exist"))))
        (should-error (agent-log-search "anything")
                      :type 'user-error)
        (should-not (agent-log--session-summary-current-p
                     session (gethash "s1" (agent-log--read-index))))))))

(ert-deftest agent-log-test-search/startup-does-not-refresh-v2 ()
  "Search uses stale-file-state v2 summaries without synchronous rehashing."
  (agent-log-test--with-temp-dir
    (let* ((content "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n")
           (jsonl-path (agent-log-test--write-file "s1.jsonl" content))
           (session (list "s1" :file jsonl-path
                          :timestamp 1
                          :project "/tmp/project"
                          :backend agent-log-test--claude-backend))
           (agent-log-rendered-directory agent-log-test--dir)
           (index (make-hash-table :test #'equal))
           (orig-require (symbol-function 'require))
           (requested nil)
           (entry (agent-log-test--summary-entry (cdr session) "A")))
      (plist-put entry :summary-jsonl-size -1)
      (puthash "s1" entry index)
      (agent-log--write-index index)
      (cl-letf (((symbol-function 'require)
                 (lambda (feature &optional filename noerror)
                   (if (eq feature 'gptel)
                       t
                     (funcall orig-require feature filename noerror))))
                ((symbol-function 'agent-log--read-all-sessions)
                 (lambda () (list session)))
                ((symbol-function 'agent-log--resolve-search-scope-backend-and-model)
                 (lambda () (cons nil "test-model")))
                ((symbol-function 'gptel-request)
                 (lambda (&rest _)
                   (setq requested t))))
        (agent-log-search "anything")
        (should requested)
        (should-not (agent-log--session-summary-current-p
                     session (gethash "s1" (agent-log--read-index))))
        (should (agent-log--session-summary-usable-p
                 (gethash "s1" (agent-log--read-index))))))))

(ert-deftest agent-log-test-search/kicks-sweep-for-missing-summaries ()
  "Search starts a background sweep before warning about missing summaries."
  (agent-log-test--with-temp-dir
    (let* ((content "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n")
           (s1-path (agent-log-test--write-file "s1.jsonl" content))
           (s2-path (agent-log-test--write-file "s2.jsonl" content))
           (s1 (list "s1" :file s1-path
                     :backend agent-log-test--claude-backend
                     :timestamp 1700000000000
                     :project "/tmp/project"))
           (s2 (list "s2" :file s2-path
                     :backend agent-log-test--claude-backend
                     :timestamp 1700000001000
                     :project "/tmp/project"))
           (sessions (list s1 s2))
           (index (make-hash-table :test #'equal))
           (orig-require (symbol-function 'require))
           (agent-log--summary-workers (make-hash-table :test #'equal))
           (agent-log-auto-summarize-sessions t)
           (agent-log-auto-summarize-sweep-interval 900)
           (agent-log-auto-summarize-sweep-limit 7)
           (agent-log--summarize-active nil)
           (agent-log--summarize-blocked-reason nil)
           (timer (run-at-time 3600 nil #'ignore))
           (agent-log--auto-summary-sweep-timer timer)
           prompt
           requested
           kicked-limit
           kicked-ids)
      (puthash "s1" (agent-log-test--summary-entry (cdr s1) "A") index)
      (unwind-protect
          (cl-letf (((symbol-function 'require)
                     (lambda (feature &optional filename noerror)
                       (if (eq feature 'gptel)
                           t
                         (funcall orig-require feature filename noerror))))
                    ((symbol-function 'agent-log--active-backend-instances)
                     (lambda () nil))
                    ((symbol-function 'agent-log--read-all-sessions)
                     (lambda () sessions))
                    ((symbol-function 'agent-log--read-index)
                     (lambda () index))
                    ((symbol-function 'agent-log--spawn-summary-sweep-worker)
                     (lambda (limit &optional session-ids)
                       (setq kicked-limit limit
                             kicked-ids session-ids)))
                    ((symbol-function 'agent-log--resolve-search-scope-backend-and-model)
                     (lambda () (cons nil "test-model")))
                    ((symbol-function 'y-or-n-p)
                     (lambda (text)
                       (setq prompt text)
                       t))
                    ((symbol-function 'gptel-request)
                     (lambda (&rest _)
                       (setq requested t))))
            (agent-log-search "anything")
            (should requested)
            (should (= kicked-limit 7))
            (should (equal kicked-ids '("s2")))
            (should (string-match-p "lack usable summaries" prompt))
            (should (string-match-p "background summary sweep" prompt))
            (should-not (string-match-p "lack current summaries" prompt)))
        (cancel-timer timer)))))

;;;;; Search metadata

(ert-deftest agent-log-test-search-gather-metadata/legacy-summary ()
  "Counts legacy summaries separately from searchable current summaries."
  (agent-log-test--with-temp-dir
    (cl-letf (((symbol-function 'agent-log--active-backend-instances)
               (lambda () nil)))
      (let* ((jsonl-content "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n")
             (jsonl-path (agent-log-test--write-file "s1.jsonl" jsonl-content))
             (session (list "s1" :file jsonl-path
                            :backend agent-log-test--claude-backend
                            :timestamp 1700000000000
                            :project "/tmp/project"))
             (index (make-hash-table :test #'equal)))
        (puthash "s1" (list :summary "Old summary"
                            :summary-oneline "Old summary")
                 index)
        (let ((metadata (agent-log--search-gather-metadata
                         (list session) index)))
          (should (= (plist-get metadata :summarized) 0))
          (should (= (plist-get metadata :unsummarized) 1))
          (should (= (plist-get metadata :legacy-summaries) 1))
          (should (= (plist-get metadata :empty-summaries) 0)))))))

(ert-deftest agent-log-test-search-gather-metadata/current-empty-summary ()
  "Counts current empty-session markers without treating them as unsummarized."
  (agent-log-test--with-temp-dir
    (cl-letf (((symbol-function 'agent-log--active-backend-instances)
               (lambda () nil)))
      (let* ((jsonl-path (agent-log-test--write-file "s1.jsonl" ""))
             (session (list "s1" :file jsonl-path
                            :backend agent-log-test--claude-backend
                            :timestamp 1700000000000
                            :project "/tmp/project"))
             (index (make-hash-table :test #'equal)))
        (puthash "s1" (agent-log-test--summary-entry
                       (cdr session) agent-log--no-conversation-sentinel)
                 index)
        (let ((metadata (agent-log--search-gather-metadata
                         (list session) index)))
          (should (= (plist-get metadata :summarized) 0))
          (should (= (plist-get metadata :unsummarized) 0))
          (should (= (plist-get metadata :legacy-summaries) 0))
          (should (= (plist-get metadata :empty-summaries) 1)))))))

(ert-deftest agent-log-test-search-gather-metadata/stale-file-state-usable ()
  "Counts hash-versioned summaries as usable despite stale file metadata."
  (agent-log-test--with-temp-dir
    (cl-letf (((symbol-function 'agent-log--active-backend-instances)
               (lambda () nil)))
      (let* ((jsonl-content "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n")
             (jsonl-path (agent-log-test--write-file "s1.jsonl" jsonl-content))
             (session (list "s1" :file jsonl-path
                            :backend agent-log-test--claude-backend
                            :timestamp 1700000000000
                            :project "/tmp/project"))
             (index (make-hash-table :test #'equal))
             (entry (agent-log-test--summary-entry (cdr session) "A")))
        (plist-put entry :summary-jsonl-size -1)
        (puthash "s1" entry index)
        (let ((metadata (agent-log--search-gather-metadata
                         (list session) index)))
          (should (= (plist-get metadata :summarized) 1))
          (should (= (plist-get metadata :unsummarized) 0))
          (should (= (plist-get metadata :legacy-summaries) 0))
          (should (= (plist-get metadata :empty-summaries) 0)))))))

(ert-deftest agent-log-test-search-apply-scope/excludes-active-sessions ()
  "Uses the same active-session exclusion as search metadata."
  (agent-log-test--with-temp-dir
    (let* ((content "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n")
           (s1-path (agent-log-test--write-file "s1.jsonl" content))
           (s2-path (agent-log-test--write-file "s2.jsonl" content))
           (s1 (list "s1" :file s1-path
                     :backend agent-log-test--claude-backend
                     :timestamp 1700000000000
                     :project "/tmp/project"))
           (s2 (list "s2" :file s2-path
                     :backend agent-log-test--claude-backend
                     :timestamp 1700000001000
                     :project "/tmp/project"))
           (sessions (list s1 s2))
           (index (make-hash-table :test #'equal))
           (scope (list :projects "all" :date-after nil :date-before nil)))
      (puthash "s1" (agent-log-test--summary-entry (cdr s1) "Active") index)
      (puthash "s2" (agent-log-test--summary-entry (cdr s2) "Inactive") index)
      (cl-letf (((symbol-function 'agent-log--active-backend-instances)
                 (lambda () (list agent-log-test--claude-backend)))
                ((symbol-function 'agent-log--active-session-ids)
                 (lambda (_backend) '("s1"))))
        (let ((metadata (agent-log--search-gather-metadata sessions index))
              (filtered (agent-log--search-apply-scope sessions index scope)))
          (should (= (plist-get metadata :summarized) 1))
          (should (equal (mapcar #'car filtered) '("s2"))))))))

(ert-deftest agent-log-test-search-no-summaries-message/legacy ()
  "Explains that legacy summaries need refreshing."
  (let ((message (agent-log--search-no-summaries-message
                  (list :legacy-summaries 2 :empty-summaries 0))))
    (should (string-match-p "predate freshness tracking" message))
    (should (string-match-p "agent-log-summarize-sessions" message))))

(ert-deftest agent-log-test-search/does-not-upgrade-before-metadata ()
  "AI search does not refresh summary fingerprints on the UI path."
  (let ((sessions nil)
        (index (make-hash-table :test #'equal))
        (orig-require (symbol-function 'require)))
    (cl-letf (((symbol-function 'require)
               (lambda (feature &optional filename noerror)
                 (if (eq feature 'gptel)
                     t
                   (funcall orig-require feature filename noerror))))
              ((symbol-function 'agent-log--read-all-sessions)
               (lambda () sessions))
              ((symbol-function 'agent-log--read-index)
               (lambda () index))
              ((symbol-function 'agent-log--upgrade-summary-index)
               (lambda (&rest _)
                 (error "search should not parse session transcripts"))))
      (should-error (agent-log-search "hello")
                    :type 'user-error))))

;;;;; Claude session titles

(ert-deftest agent-log-test-claude-latest-custom-title ()
  "Finds the latest custom-title entry in a Claude JSONL file."
  (agent-log-test--with-temp-dir
    (let* ((content (concat "{\"type\":\"custom-title\",\"customTitle\":\"Old\",\"sessionId\":\"s1\"}\n"
                            "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"continued\"}}\n"
                            "{\"type\":\"custom-title\",\"customTitle\":\"New\",\"sessionId\":\"s1\"}\n"))
           (jsonl-path (agent-log-test--write-file "s1.jsonl" content)))
      (should (equal (agent-log-claude--latest-custom-title jsonl-path)
                     "New")))))

(ert-deftest agent-log-test-claude-should-write-summary-title ()
  "Updates a title only when it matches the previous summary."
  (agent-log-test--with-temp-dir
    (let* ((content "{\"type\":\"custom-title\",\"customTitle\":\"Old summary\",\"sessionId\":\"s1\"}\n")
           (jsonl-path (agent-log-test--write-file "s1.jsonl" content)))
      (should (agent-log-claude--should-write-summary-title-p
               jsonl-path "Old summary"))
      (should-not (agent-log-claude--should-write-summary-title-p
                   jsonl-path "Different summary")))))

;;;;; Outline level

(ert-deftest agent-log-test-outline-level ()
  "Returns correct outline level based on # count."
  (with-temp-buffer
    (insert "## Heading\n")
    (goto-char (point-min))
    (looking-at "##+ ")
    (should (= (agent-log--outline-level) 2)))
  (with-temp-buffer
    (insert "#### Sub-heading\n")
    (goto-char (point-min))
    (looking-at "##+ ")
    (should (= (agent-log--outline-level) 4))))

;;;;; Extract session ID from buffer

(ert-deftest agent-log-test-extract-session-id-from-buffer ()
  "Extracts session ID from front matter."
  (with-temp-buffer
    (insert "<!-- session: abc-def-123 -->\n<!-- source: /tmp/test.jsonl -->\n")
    (should (equal (agent-log--extract-session-id-from-buffer) "abc-def-123"))))

(ert-deftest agent-log-test-extract-session-id-from-buffer/not-found ()
  "Returns nil when no session ID in buffer."
  (with-temp-buffer
    (insert "No front matter here\n")
    (should (null (agent-log--extract-session-id-from-buffer)))))

(ert-deftest agent-log-test-extract-source-file-from-buffer ()
  "Extracts source JSONL path from front matter."
  (with-temp-buffer
    (insert "<!-- session: abc-def-123 -->\n")
    (insert "<!-- source: /tmp/test.jsonl -->\n")
    (should (equal (agent-log--extract-source-file-from-buffer)
                   "/tmp/test.jsonl"))))

(ert-deftest agent-log-test-resume-session/hydrates-direct-rendered-buffer ()
  "Resumes direct-opened rendered logs using front matter."
  (agent-log-test--with-temp-dir
    (let* ((project-dir (expand-file-name "project" agent-log-test--dir))
           (jsonl-path (agent-log-test--write-file
                        "session.jsonl"
                        (format "{\"type\":\"progress\",\"cwd\":%S}\n"
                                project-dir)))
           (backend (agent-log--make-claude
                     :name "Claude Code"
                     :key 'claude-code
                     :directory agent-log-test--dir))
           called)
      (make-directory project-dir t)
      (with-temp-buffer
        (insert "<!-- session: abc-def-123 -->\n")
        (insert (format "<!-- source: %s -->\n" jsonl-path))
        (cl-letf (((symbol-function 'agent-log--active-backend-instances)
                   (lambda () (list backend)))
                  ((symbol-function 'agent-log--resume-session)
                   (lambda (actual-backend session-id)
                     (setq called (list actual-backend session-id
                                        agent-log--session-project)))))
          (agent-log-resume-session))
        (should (equal called (list backend "abc-def-123" project-dir)))
        (should (eq agent-log--backend backend))
        (should (equal agent-log--source-file jsonl-path))))))

(ert-deftest agent-log-test-resume-session/claude-source-fallback-directory ()
  "Starts Claude in the source-derived project when history is stale."
  (agent-log-test--with-temp-dir
    (let* ((project-dir (expand-file-name "My Drive/repos/ta65"
                                          agent-log-test--dir))
           (encoded (agent-log-claude--encode-project-path project-dir))
           (claude-dir (expand-file-name ".claude" agent-log-test--dir))
           (jsonl-path (agent-log-test--write-file
                        (format ".claude/projects/%s/s1.jsonl" encoded)
                        ""))
           (history-path (agent-log-test--write-file
                          ".claude/history.jsonl"
                          "{\"sessionId\":\"s1\",\"project\":\"/missing\"}\n"))
           (backend (agent-log--make-claude
                     :name "Claude Code"
                     :key 'claude-code
                     :directory claude-dir))
           (agent-log-directory (file-name-directory history-path))
           (orig-require (symbol-function 'require))
           called)
      (make-directory project-dir t)
      (with-temp-buffer
        (insert "<!-- session: s1 -->\n")
        (insert (format "<!-- source: %s -->\n" jsonl-path))
        (cl-letf (((symbol-function 'agent-log--active-backend-instances)
                   (lambda () (list backend)))
                  ((symbol-function 'agent-log-claude--find-existing-encoded-project)
                   (lambda (actual-encoded)
                     (and (equal actual-encoded encoded) project-dir)))
                  ((symbol-function 'require)
                   (lambda (feature &optional filename noerror)
                     (if (eq feature 'claude-code)
                         t
                       (funcall orig-require feature filename noerror))))
                  ((symbol-function 'claude-code--start)
                   (lambda (&rest args)
                     (setq called (list args (claude-code--directory)))))
                  ((symbol-function 'claude-code--directory)
                   (lambda () default-directory)))
          (agent-log-resume-session))
        (should (equal called
                       (list (list nil (list "--resume" "s1"))
                             (file-name-as-directory project-dir))))))))

;;;;; Ensure rendered (integration)

(ert-deftest agent-log-test-ensure-rendered/first-time ()
  "Creates rendered file on first call."
  (agent-log-test--with-temp-dir
    (let* ((agent-log-rendered-directory
            (expand-file-name "rendered" agent-log-test--dir))
           (jsonl-content
            (concat
             "{\"type\":\"user\",\"timestamp\":\"2023-11-14T12:00:00Z\","
             "\"message\":{\"role\":\"user\",\"content\":\"hi\"}}\n"))
           (jsonl-path (agent-log-test--write-file "test.jsonl" jsonl-content))
           (metadata (list :file jsonl-path :timestamp 1700000000000
                           :project "/project" :display "hi"))
           (result (agent-log--ensure-rendered "s1" metadata)))
      (should (file-exists-p result))
      (let ((content (with-temp-buffer
                       (insert-file-contents result)
                       (buffer-string))))
        (should (string-match-p "## User" content))))))

(ert-deftest agent-log-test-ensure-rendered/cached ()
  "Returns cached path when file is up-to-date."
  (agent-log-test--with-temp-dir
    (let* ((agent-log-rendered-directory
            (expand-file-name "rendered" agent-log-test--dir))
           (backend
            (agent-log--make-claude
             :name "Claude" :key 'claude-code
             :directory agent-log-test--dir))
           (jsonl-content "{\"type\":\"user\",\"timestamp\":\"2023-11-14T12:00:00Z\",\"message\":{\"role\":\"user\",\"content\":\"hi\"}}\n")
           (jsonl-path (agent-log-test--write-file "test.jsonl" jsonl-content))
           (metadata (list :file jsonl-path :timestamp 1700000000000
                           :project "/project" :display "hi"
                           :backend backend)))
      ;; First call — renders
      (let ((path1 (agent-log--ensure-rendered "s1" metadata)))
        ;; Append a marker without destroying the ownership front matter.
        (with-temp-buffer
          (insert "\nMARKER: original render\n")
          (write-region (point-min) (point-max) path1 t 'quiet))
        ;; Second call — should use cache (same jsonl size)
        (let ((path2 (agent-log--ensure-rendered "s1" metadata)))
          (should (equal path1 path2))
          ;; Content should still be our marker (not re-rendered)
          (let ((content (with-temp-buffer
                           (insert-file-contents path2)
                           (buffer-string))))
            (should (string-match-p "MARKER: original render" content))))))))

(ert-deftest agent-log-test-ensure-rendered/path-change-rerenders ()
  "Re-renders and retires the old file when display metadata changes."
  (agent-log-test--with-temp-dir
    (let* ((agent-log-rendered-directory
            (expand-file-name "rendered" agent-log-test--dir))
           (backend
            (agent-log--make-claude
             :name "Claude" :key 'claude-code
             :directory agent-log-test--dir))
           (jsonl-content "{\"type\":\"user\",\"timestamp\":\"2023-11-14T12:00:00Z\",\"message\":{\"role\":\"user\",\"content\":\"hi\"}}\n")
           (jsonl-path (agent-log-test--write-file "test.jsonl" jsonl-content))
           (old-metadata (list :file jsonl-path :timestamp 1700000000000
                               :project "/project" :display "old"
                               :backend backend))
           (new-metadata (list :file jsonl-path :timestamp 1700000000000
                               :project "/project" :display "hi"
                               :backend backend))
           (path1 (agent-log--ensure-rendered "s1" old-metadata))
           (path2 (agent-log--ensure-rendered "s1" new-metadata)))
      (should-not (equal path1 path2))
      (should (string-match-p "hi--claude-code--s1\\.md\\'" path2))
      (should (file-exists-p path2))
      (should-not (file-exists-p path1)))))

(ert-deftest agent-log-test-ensure-rendered/indexed-current-beats-stale-target ()
  "Migration copies the indexed current artifact over a stale target."
  (agent-log-test--with-temp-dir
    (let* ((agent-log-rendered-directory
            (expand-file-name "rendered" agent-log-test--dir))
           (backend
            (agent-log--make-claude
             :name "Claude" :key 'claude-code
             :directory agent-log-test--dir))
           (source
            (agent-log-test--write-file
             "session.jsonl"
             "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hi\"}}\n"))
           (old-metadata
            (list :file source :timestamp 1700000000000
                  :project "/project" :display "Old" :backend backend))
           (new-metadata
            (list :file source :timestamp 1700000000000
                  :project "/project" :display "New" :backend backend))
           (old-path (agent-log--ensure-rendered "s1" old-metadata))
           (new-path (agent-log--rendered-filepath "s1" new-metadata)))
      (with-temp-buffer
        (insert "\nCURRENT\n")
        (write-region (point-min) (point-max) old-path t 'quiet))
      (make-directory (file-name-directory new-path) t)
      (with-temp-file new-path
        (insert (agent-log--render-front-matter
                 "s1" source
                 (file-attribute-size (file-attributes source))
                 backend)
                "STALE\n"))
      (should (equal (agent-log--ensure-rendered "s1" new-metadata)
                     new-path))
      (let ((content (with-temp-buffer
                       (insert-file-contents new-path)
                       (buffer-string))))
        (should (string-search "CURRENT" content))
        (should-not (string-search "STALE" content)))
      (should-not (file-exists-p old-path)))))

(ert-deftest agent-log-test-ensure-rendered/refuses-wrong-owner-target ()
  "Never overwrites a canonical path whose front matter has another owner."
  (agent-log-test--with-temp-dir
    (let* ((agent-log-rendered-directory
            (expand-file-name "rendered" agent-log-test--dir))
           (backend
            (agent-log--make-claude
             :name "Claude" :key 'claude-code
             :directory agent-log-test--dir))
           (source (agent-log-test--write-file "session.jsonl" "{}\n"))
           (metadata
            (list :file source :timestamp 1700000000000
                  :project "/project" :display "Target" :backend backend))
           (target (agent-log--rendered-filepath "s1" metadata)))
      (make-directory (file-name-directory target) t)
      (with-temp-file target
        (insert (agent-log--render-front-matter
                 "other" source 3 backend)
                "DO NOT OVERWRITE\n"))
      (should-error (agent-log--ensure-rendered "s1" metadata))
      (let ((content (with-temp-buffer
                       (insert-file-contents target)
                       (buffer-string))))
        (should (string-search "DO NOT OVERWRITE" content)))
      (should-not (gethash "s1" (agent-log--read-index))))))

(ert-deftest agent-log-test-ensure-rendered/rerenders-source-mismatch ()
  "A same-ID artifact from another source is not accepted as canonical."
  (agent-log-test--with-temp-dir
    (let* ((agent-log-rendered-directory
            (expand-file-name "rendered" agent-log-test--dir))
           (backend
            (agent-log--make-claude
             :name "Claude" :key 'claude-code
             :directory agent-log-test--dir))
           (content
            (concat
             "{\"type\":\"user\",\"timestamp\":\"2026-01-01T00:00:00Z\","
             "\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n"))
           (old-source (agent-log-test--write-file "old.jsonl" content))
           (new-source (agent-log-test--write-file "new.jsonl" content))
           (metadata
            (list :file new-source :timestamp 0 :project "/project"
                  :display "hello" :backend backend))
           (target (agent-log--rendered-filepath "s1" metadata))
           (index (make-hash-table :test #'equal))
           (size (file-attribute-size (file-attributes old-source))))
      (make-directory (file-name-directory target) t)
      (with-temp-file target
        (insert (agent-log--render-front-matter
                 "s1" old-source size backend)))
      (puthash "s1" (list :file target :jsonl-size size) index)
      (agent-log--write-index index)
      (agent-log--ensure-rendered "s1" metadata)
      (should
       (agent-log--same-path-p
        (plist-get (agent-log--rendered-front-matter target) :source)
        new-source)))))

(ert-deftest agent-log-test-ensure-rendered/deferred-index-update ()
  "Archive sync can update one in-memory index without per-session rewrites."
  (agent-log-test--with-temp-dir
    (let* ((agent-log-rendered-directory
            (expand-file-name "rendered" agent-log-test--dir))
           (source
            (agent-log-test--write-file
             "session.jsonl"
             (concat
              "{\"type\":\"user\",\"timestamp\":\"2026-01-01T00:00:00Z\","
              "\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n")))
           (metadata
            (list :file source :timestamp 0 :project "/project"
                  :display "hello"
                  :backend agent-log-test--claude-backend))
           (index (make-hash-table :test #'equal))
           (writes 0))
      (cl-letf (((symbol-function 'agent-log--write-index)
                 (lambda (_index) (cl-incf writes))))
        (agent-log--ensure-rendered "s1" metadata index t))
      (should (= writes 0))
      (should (plist-get (gethash "s1" index) :file)))))

(ert-deftest agent-log-test-trash-rendered-file/refuses-outside-root ()
  "A managed-looking file outside the rendered root is never trashed."
  (agent-log-test--with-temp-dir
    (let* ((agent-log-rendered-directory
            (expand-file-name "rendered" agent-log-test--dir))
           (outside
            (agent-log-test--write-file
             "outside.md"
             "<!-- session: s1 -->\n<!-- source: /tmp/source.jsonl -->\n")))
      (should-error (agent-log--trash-rendered-file outside))
      (should (file-exists-p outside)))))

(ert-deftest agent-log-test-rendered-filepath/refuses-project-escape ()
  "A hostile project leaf cannot place rendered output outside its root."
  (agent-log-test--with-temp-dir
    (let ((agent-log-rendered-directory
           (expand-file-name "rendered" agent-log-test--dir)))
      (should-error
       (agent-log--rendered-filepath
        "s1"
        (list :timestamp 0 :project ".." :display "x"
              :backend agent-log-test--claude-backend))))))

;;;;; Live updates

(defvar agent-log-test--renders nil
  "The whole renders that live updates asked for, as a count.")

(defmacro agent-log-test--with-open-log (key bytes &rest body)
  "Open a log of backend KEY that holds BYTES, and run BODY in its buffer.
The log is not watched.  A whole render that a live update asks for is
done at once, in this process, and counted in `agent-log-test--renders'.
BODY can use `log', the path of the log."
  (declare (indent 2) (debug t))
  `(agent-log-test--with-temp-dir
     (let* ((agent-log-test--dir
             ;; Emacs asks about a changed file that is written by this name.
             (file-truename agent-log-test--dir))
            (agent-log-rendered-directory
             (expand-file-name "rendered" agent-log-test--dir))
            (agent-log-live-update nil)
            (agent-log--index-cache nil)
            (agent-log--index-cache-state nil)
            (agent-log-test--renders 0)
            (process-environment
             (cons (concat "CODEX_HOME=" agent-log-test--dir)
                   process-environment))
            (log (agent-log-test--write-file "sessions/log.jsonl" ""))
            (buffer nil))
       (agent-log-test--write-bytes log ,bytes)
       (cl-letf (((symbol-function 'agent-log--render-session-async)
                  (lambda (session _index _defer-index-write callback)
                    (cl-incf agent-log-test--renders)
                    (agent-log--ensure-rendered (car session) (cdr session))
                    (funcall callback nil))))
         (unwind-protect
             (with-current-buffer
                 (setq buffer (agent-log-test--open-log ,key log))
               ,@body)
           (when (buffer-live-p buffer)
             (kill-buffer buffer)))))))

(defun agent-log-test--open-log (key log)
  "Open LOG, of backend KEY, and return its buffer."
  (save-window-excursion
    (agent-log--open-rendered "s" (agent-log-test--log-metadata key log "Hello"))
    (current-buffer)))

(defun agent-log-test--log-metadata (key log display)
  "Return the metadata of LOG, of backend KEY, with DISPLAY for its name."
  (list :file log :timestamp 0 :project "/p" :display display
        :backend (agent-log-test--backend key)))

(defun agent-log-test--log-gets (bytes)
  "Add BYTES to the log of the current buffer, and tell the buffer."
  (agent-log-test--write-bytes agent-log--source-file bytes t)
  (agent-log--handle-file-change))

(defun agent-log-test--count (text)
  "Return how many times TEXT occurs in the current buffer."
  (save-excursion
    (how-many (regexp-quote text) (point-min) (point-max))))

(defun agent-log-test--should-match-log ()
  "Check that the buffer and its file are what a new render of the log gives.
What comes before the session's heading is left out, since it says when
the file was first made."
  (let* ((fresh (expand-file-name "fresh.md" agent-log-test--dir))
         (render (agent-log--render-to-file
                  agent-log--session-id
                  (plist-put (agent-log--buffer-metadata) :rendered-file fresh)))
         (text (buffer-substring-no-properties (point-min) (point-max))))
    (should (equal text (agent-log-test--file-text agent-log--rendered-file)))
    (should (equal (agent-log-test--from-heading text)
                   (agent-log-test--from-heading
                    (agent-log-test--file-text fresh))))
    (should (equal (list agent-log--file-offset agent-log--turn-offset)
                   (list (plist-get render :jsonl-size)
                         (plist-get render :jsonl-turn))))
    (should-not (buffer-modified-p))))

(defun agent-log-test--from-heading (text)
  "Return the part of TEXT, a rendered log, from the session's heading on."
  (substring text (string-search "# Session: " text)))

(defun agent-log-test--codex-turn ()
  "Return the lines of one turn of Codex, of many records, as a list."
  (list (agent-log-test--item
         :type "reasoning"
         :summary [(:type "summary_text" :text "Thinking hard")])
        (agent-log-test--item :type "function_call" :name "shell"
                              :arguments "{\"command\":\"ls\"}" :call_id "c1")
        (agent-log-test--item :type "function_call_output" :call_id "c1"
                              :output "file.txt")
        (agent-log-test--said 'codex "assistant" "One file")))

(defun agent-log-test--visible-text ()
  "Return the text of the current buffer that is not hidden."
  (let ((position (point-min)) parts)
    (while (< position (point-max))
      (let ((next (next-single-char-property-change position 'invisible)))
        (unless (invisible-p position)
          (push (buffer-substring-no-properties position next) parts))
        (setq position next)))
    (apply #'concat (nreverse parts))))

(ert-deftest agent-log-test-live-update/record-in-pieces ()
  "A record that comes byte by byte appears once, when it is whole."
  (dolist (key '(claude-code codex))
    (agent-log-test--with-open-log key (agent-log-test--said key "user" "Hello")
      (let* ((line (agent-log-test--said key "assistant" "né 🦊 done"))
             (whole (- (length line) 2)))
        (dotimes (i (length line))
          (agent-log-test--log-gets (substring line i (1+ i)))
          (should (= (agent-log-test--count "né 🦊 done") (if (< i whole) 0 1)))))
      (agent-log-test--should-match-log)
      (should (= agent-log-test--renders 0)))))

(ert-deftest agent-log-test-live-update/opened-amid-record ()
  "A log opened while a record is being written gets that record once."
  (dolist (key '(claude-code codex))
    (let* ((hello (agent-log-test--said key "user" "Hello"))
           (line (agent-log-test--said key "assistant" "né 🦊 done"))
           (fox (string-search (encode-coding-string "🦊" 'utf-8) line)))
      (dolist (split (list 0 1 (1+ fox) (- (length line) 2) (1- (length line))
                           (length line)))
        (agent-log-test--with-open-log key (concat hello (substring line 0 split))
          (agent-log-test--log-gets (substring line split))
          (should (= (agent-log-test--count "né 🦊 done") 1))
          (agent-log-test--should-match-log)
          (should (= agent-log-test--renders 0)))))))

(ert-deftest agent-log-test-live-update/codex-turn-is-one-turn ()
  "The records of one turn of Codex share one heading as they come."
  (agent-log-test--with-open-log 'codex (agent-log-test--said 'codex "user" "Hello")
    (cl-loop for line in (agent-log-test--codex-turn)
             ;; What follows the result of a tool is a turn of its own.
             for headings in '(1 1 1 2)
             do (agent-log-test--log-gets line)
             (agent-log-test--should-match-log)
             (should (= (agent-log-test--count "## Assistant — ") headings)))
    (agent-log-test--log-gets (agent-log-test--said 'codex "assistant" "More"))
    (agent-log-test--log-gets (agent-log-test--said 'codex "user" "Thanks"))
    (agent-log-test--should-match-log)
    (should (= (agent-log-test--count "## Assistant — ") 2))
    (should (= (agent-log-test--count "One file") 1))
    (should (= agent-log-test--renders 0))))

(ert-deftest agent-log-test-live-update/redacts ()
  "Secrets in what a log gets stay out of the buffer and the file."
  (let ((secret (concat "ghp_" (make-string 36 ?a))))
    (agent-log-test--with-open-log 'codex (agent-log-test--said 'codex "user" "Hello")
      (dolist (line (agent-log-test--codex-turn))
        (agent-log-test--log-gets line))
      (agent-log-test--log-gets
       (agent-log-test--said 'codex "assistant" (concat "Key " secret)))
      (should (= (agent-log-test--count secret) 0))
      (should (= (agent-log-test--count "Key [REDACTED:github-token") 1))
      (agent-log-test--should-match-log)
      (should (= agent-log-test--renders 0)))))

(ert-deftest agent-log-test-live-update/shows-sections-as-configured ()
  "What a log gets is collapsed or hidden like the rest of the buffer."
  (dolist (show '(visible collapsed hidden))
    (let ((agent-log-show-tools show)
          (agent-log-show-thinking show))
      (agent-log-test--with-open-log 'codex (agent-log-test--said 'codex "user" "Hello")
        (dolist (line (agent-log-test--codex-turn))
          (agent-log-test--log-gets line)
          (let ((live (agent-log-test--visible-text)))
            (agent-log--collapse-as-configured)
            (should (equal live (agent-log-test--visible-text)))))
        (let ((text (agent-log-test--visible-text)))
          (should (string-search "One file" text))
          (should (eq (and (string-search "#### Thinking" text) t)
                      (not (eq show 'hidden))))
          (should (eq (and (string-search "Thinking hard" text) t)
                      (eq show 'visible))))))))

(ert-deftest agent-log-test-live-update/keeps-sections-open ()
  "A section that was expanded by hand stays open when the log grows."
  (let ((agent-log-show-tools 'collapsed)
        (agent-log-show-thinking 'collapsed))
    (agent-log-test--with-open-log 'codex
        (apply #'concat (agent-log-test--said 'codex "user" "Hello")
               (butlast (agent-log-test--codex-turn)))
      (goto-char (point-min))
      (re-search-forward "^#### Thinking")
      (agent-log-toggle-section)
      (should (string-search "Thinking hard" (agent-log-test--visible-text)))
      (agent-log-test--log-gets (car (last (agent-log-test--codex-turn))))
      (agent-log-test--log-gets (agent-log-test--said 'codex "user" "Thanks"))
      (let ((text (agent-log-test--visible-text)))
        (should (string-search "Thinking hard" text))
        (should (string-search "Thanks" text))
        (should-not (string-search "file.txt" text))))))

(ert-deftest agent-log-test-live-update/point ()
  "Point stays on its text, or at the end when it was there."
  (dolist (line (cdr (agent-log-test--codex-turn)))
    (agent-log-test--with-open-log 'codex
        (concat (agent-log-test--said 'codex "user" "Hello")
                (car (agent-log-test--codex-turn)))
      (goto-char (point-min))
      (search-forward "Thinking ha")
      (agent-log-test--log-gets line)
      (should (looking-back "Thinking ha" (pos-bol)))
      (goto-char (point-max))
      (agent-log-test--log-gets (agent-log-test--said 'codex "user" "More"))
      (should (eobp)))))

(ert-deftest agent-log-test-live-update/narrowed ()
  "A buffer that shows only a part of its text is brought up to date too."
  (agent-log-test--with-open-log 'claude-code
      (agent-log-test--said 'claude-code "user" "Hello")
    (goto-char (point-min))
    (narrow-to-region (point) (line-end-position))
    (let ((shown (buffer-string)))
      (agent-log-test--log-gets (agent-log-test--said 'claude-code "assistant" "Hi"))
      (should (equal (buffer-string) shown)))
    (widen)
    (agent-log-test--should-match-log)
    (should (= agent-log-test--renders 0))))

(ert-deftest agent-log-test-live-update/file-changed-above ()
  "A rendered file that another program changed above the last turn is updated.
Emacs does not ask about it."
  (agent-log-test--with-open-log 'claude-code
      (agent-log-test--said 'claude-code "user" "Hello")
    (let ((text (agent-log-test--file-text agent-log--rendered-file)))
      (agent-log-test--write-bytes agent-log--rendered-file
                                   (concat "<!-- new -->\n" text)))
    (set-file-times agent-log--rendered-file (time-subtract nil 100))
    (agent-log-test--log-gets (agent-log-test--said 'claude-code "assistant" "Hi"))
    (should (= (agent-log-test--count "Hi\n") 1))
    (should (equal (agent-log-test--file-text agent-log--rendered-file)
                   (concat "<!-- new -->\n" (buffer-string))))
    (should (verify-visited-file-modtime))
    (should (= agent-log-test--renders 0))))

(ert-deftest agent-log-test-live-update/log-replaced ()
  "A log that was rewritten is rendered again, and then grows as before."
  (dolist (new `(,(agent-log-test--said 'claude-code "user" "Bye")
                 ,(apply #'concat
                         (make-list 9 (agent-log-test--said
                                       'claude-code "user" "Longer than before")))
                 "\n"))
    (agent-log-test--with-open-log 'claude-code
        (concat (agent-log-test--said 'claude-code "user" "Hello")
                (agent-log-test--said 'claude-code "assistant" "Hi"))
      (agent-log-test--write-bytes log new)
      (agent-log--handle-file-change)
      (agent-log-test--should-match-log)
      (should (= agent-log-test--renders 1))
      (agent-log-test--log-gets (agent-log-test--said 'claude-code "user" "More"))
      (agent-log-test--log-gets (agent-log-test--said 'claude-code "user" "Most"))
      (agent-log-test--should-match-log)
      (should (= agent-log-test--renders (if (equal new "\n") 2 1))))))

(ert-deftest agent-log-test-live-update/log-rewritten-to-fit ()
  "A rewritten log is noticed also when its records end where they did.
Here the first record is longer than it was, and the last shorter, so
that the last turn starts elsewhere."
  (cl-flet ((bytes (first last)
              (concat (agent-log-test--said 'claude-code "user" first)
                      (agent-log-test--said 'claude-code "user" "Two")
                      (agent-log-test--line :type "progress" :cwd last))))
    (agent-log-test--with-open-log 'claude-code (bytes "Secret" "/project")
      (should (= (string-bytes (bytes "Secret" "/project"))
                 (string-bytes (bytes "Redacted" "/proje"))))
      (agent-log-test--write-bytes log (bytes "Redacted" "/proje"))
      (agent-log-test--log-gets (agent-log-test--said 'claude-code "assistant" "Hi"))
      (should (= (agent-log-test--count "Secret") 0))
      (agent-log-test--should-match-log)
      (should (= agent-log-test--renders 1)))))

(ert-deftest agent-log-test-live-update/no-turn-to-build-on ()
  "Without a message, or with an old index, the first update renders afresh."
  (agent-log-test--with-open-log 'claude-code
      (agent-log-test--line :type "progress" :cwd "/p")
    (agent-log-test--log-gets (agent-log-test--said 'claude-code "user" "Hello"))
    (agent-log-test--should-match-log)
    (agent-log-test--log-gets (agent-log-test--said 'claude-code "user" "More"))
    (agent-log-test--should-match-log)
    (should (= agent-log-test--renders 1)))
  (agent-log-test--with-open-log 'claude-code
      (agent-log-test--said 'claude-code "user" "Hello")
    (agent-log--set-offsets
     (list :jsonl-size (file-attribute-size (file-attributes log))))
    (agent-log-test--log-gets (agent-log-test--said 'claude-code "user" "More"))
    (agent-log-test--log-gets (agent-log-test--said 'claude-code "user" "Most"))
    (agent-log-test--should-match-log)
    (should (= agent-log-test--renders 1))))

(ert-deftest agent-log-test-live-update/waits-for-rest-of-record ()
  "Part of a record alone never makes a log be rendered again."
  (agent-log-test--with-open-log 'claude-code
      (agent-log-test--line :type "progress" :cwd "/p")
    (dolist (part '("{\"type\":" "\"user\"," "\"message\":"))
      (agent-log-test--log-gets part))
    (should (= agent-log-test--renders 0))))

(ert-deftest agent-log-test-live-update/text-does-not-match ()
  "A changed setting makes one whole render; text that never matches, a stop."
  (cl-flet ((result (text)
              (agent-log-test--item :type "function_call_output" :call_id "c1"
                                    :output text)))
    (agent-log-test--with-open-log 'codex
        (concat (agent-log-test--said 'codex "user" "Hello") (result "result 1"))
      (let ((agent-log-max-tool-result-length 3))
        (dolist (text '("result 2" "result 3"))
          (agent-log-test--log-gets (result text))
          (agent-log-test--should-match-log)
          (should (= agent-log-test--renders 1))))
      (let ((render (symbol-function 'agent-log--ensure-rendered))
            messages)
        (cl-letf (((symbol-function 'agent-log--ensure-rendered)
                   ;; As if the other process did not have the same settings.
                   (lambda (&rest args)
                     (let ((agent-log-max-tool-result-length 5))
                       (apply render args))))
                  ((symbol-function 'message)
                   (lambda (format &rest args)
                     (push (apply #'format format args) messages))))
          (dotimes (_ 4)
            (agent-log-test--log-gets (result "result"))))
        (should (= agent-log-test--renders 2))
        (should (= (length messages) 1))
        (should (string-match-p "stopped updating .*press g" (car messages))))
      (agent-log-refresh)
      (agent-log-test--log-gets (result "last result"))
      (agent-log-test--should-match-log)
      (should (= agent-log-test--renders 2)))))

(ert-deftest agent-log-test-live-update/failed-write ()
  "When the file cannot be written nothing changes, and the next update helps."
  (agent-log-test--with-open-log 'claude-code
      (agent-log-test--said 'claude-code "user" "Hello")
    (let ((before (buffer-string))
          (offset agent-log--file-offset)
          (inhibit-message t))
      (agent-log-test--write-bytes
       log (agent-log-test--said 'claude-code "assistant" "Hi") t)
      (cl-letf (((symbol-function 'write-region)
                 (lambda (&rest _) (signal 'file-error '("No space left")))))
        (agent-log--handle-file-change))
      (should (equal (buffer-string) before))
      (should (= agent-log--file-offset offset))
      (agent-log--handle-file-change)
      (should (= (agent-log-test--count "## Assistant — ") 1))
      (agent-log-test--should-match-log)
      (should (= agent-log-test--renders 0)))))

(ert-deftest agent-log-test-live-update/file-moves ()
  "When the rendered file gets another name, the buffer follows it."
  (agent-log-test--with-open-log 'claude-code
      (agent-log-test--said 'claude-code "user" "Hello")
    (let ((old agent-log--rendered-file)
          (metadata (agent-log-test--log-metadata 'claude-code log "New"))
          (more (agent-log-test--said 'claude-code "user" "More"))
          new)
      (agent-log-test--log-gets (agent-log-test--said 'claude-code "assistant" "Hi"))
      (setq new (agent-log--ensure-rendered "s" metadata))
      (should-not (equal new old))
      (should-not (file-exists-p old))
      (should (equal agent-log--rendered-file new))
      (should (equal buffer-file-name new))
      (should (eq major-mode 'agent-log-mode))
      (agent-log-test--log-gets more)
      (agent-log-test--should-match-log)
      (should (agent-log--rendered-owner-matches-p new "s" agent-log--backend))
      (kill-buffer buffer)
      (let ((size (file-attribute-size (file-attributes log))))
        (should (equal (agent-log--render-fields
                        (gethash "s" (agent-log--read-index)))
                       (list :file new :jsonl-size size
                             :jsonl-turn (- size (length more))))))
      (should (equal (agent-log--ensure-rendered "s" metadata) new)))))

(ert-deftest agent-log-test-live-update/close-and-reopen ()
  "Closing puts in the index what the file holds, and only if that changed."
  (agent-log-test--with-open-log 'claude-code
      (agent-log-test--said 'claude-code "user" "Hello")
    (let ((write (symbol-function 'agent-log--write-index))
          (writes 0))
      (cl-letf (((symbol-function 'agent-log--write-index)
                 (lambda (index) (cl-incf writes) (funcall write index))))
        (kill-buffer buffer)
        (should (= writes 0))
        (with-current-buffer (agent-log-test--open-log 'claude-code log)
          (agent-log-test--log-gets
           (agent-log-test--said 'claude-code "assistant" "Hi"))
          (kill-buffer))
        (should (= writes 1)))
      (cl-letf (((symbol-function 'agent-log--render-to-file)
                 (lambda (&rest _) (ert-fail "Rendered a current file again"))))
        (setq buffer (agent-log-test--open-log 'claude-code log)))
      (with-current-buffer buffer
        (agent-log-test--log-gets (agent-log-test--said 'claude-code "user" "More"))
        (agent-log-test--should-match-log)
        (should (= agent-log-test--renders 0))
        (kill-buffer))
      (agent-log-test--write-bytes
       log (agent-log-test--said 'claude-code "user" "While closed") t)
      (with-current-buffer (setq buffer (agent-log-test--open-log 'claude-code log))
        (should (= (agent-log-test--count "While closed") 1))
        (agent-log-test--should-match-log)))))

(ert-deftest agent-log-test-open-rendered/file-changed ()
  "Opening a log again shows its file as it is now, without asking."
  (agent-log-test--with-open-log 'claude-code
      (agent-log-test--said 'claude-code "user" "Hello")
    (let ((index (agent-log--read-index)))
      (agent-log--index-merge
       index "s" '(:summary "A greeting" :summary-oneline "A greeting"))
      (agent-log--write-index index)
      (agent-log--update-rendered-summary-file "s" index)
      (set-file-times agent-log--rendered-file (time-add nil 10)))
    (cl-letf (((symbol-function 'yes-or-no-p)
               (lambda (prompt) (ert-fail prompt))))
      (should (eq (agent-log-test--open-log 'claude-code log) buffer))
      (should (= (agent-log-test--count "**Summary**: A greeting") 1))
      (agent-log-test--log-gets (agent-log-test--said 'claude-code "user" "More"))
      (agent-log-test--should-match-log))))

(ert-deftest agent-log-test-refresh/log-grew ()
  "Refreshing renders the log afresh, without asking, and updates go on."
  (agent-log-test--with-open-log 'codex (agent-log-test--said 'codex "user" "Hello")
    (cl-letf (((symbol-function 'yes-or-no-p) (lambda (prompt) (ert-fail prompt)))
              ((symbol-function 'ask-user-about-supersession-threat)
               (lambda (file) (ert-fail file))))
      (agent-log-test--write-bytes
       log (apply #'concat (butlast (agent-log-test--codex-turn))) t)
      (agent-log-refresh)
      (agent-log-test--should-match-log)
      (agent-log-test--log-gets (car (last (agent-log-test--codex-turn))))
      (agent-log-test--should-match-log)
      (should (= (agent-log-test--count "One file") 1))
      (should (= agent-log-test--renders 0)))))

(ert-deftest agent-log-test-render-again/outcomes ()
  "After a render that did not reach the buffer, updates go on or stop."
  (dolist (err '((agent-log--source-changed) (agent-log--index-changed)
                 (agent-log--summary-changed) (agent-log--render-superseded)
                 (error "Boom")))
    (agent-log-test--with-open-log 'claude-code
        (agent-log-test--line :type "progress" :cwd "/p")
      (let ((render (symbol-function 'agent-log--render-session-async))
            (inhibit-message t)
            (calls 0))
        (cl-letf (((symbol-function 'agent-log--render-session-async)
                   (lambda (session index defer callback)
                     (if (= (cl-incf calls) 1)
                         (funcall callback err)
                       (funcall render session index defer callback)))))
          (agent-log-test--log-gets (agent-log-test--said 'claude-code "user" "Hello"))
          (pcase (car err)
            ('agent-log--render-superseded
             (should (= calls 1))
             (should-not agent-log--render-state))
            ('error
             (should (eq agent-log--render-state 'failed))
             (agent-log--handle-file-change)
             (should (= calls 1)))
            (_ (agent-log-test--should-match-log)
               (should (= calls 2)))))))))

(ert-deftest agent-log-test-render-again/overtaken ()
  "The end of one render says nothing about a later one."
  (agent-log-test--with-open-log 'claude-code
      (agent-log-test--line :type "progress" :cwd "/p")
    (let (callbacks)
      (cl-letf (((symbol-function 'agent-log--render-session-async)
                 (lambda (_session _index _defer callback)
                   (push callback callbacks))))
        (agent-log-test--log-gets (agent-log-test--line :type "progress" :cwd "/p"))
        ;; While that is under way nothing more is asked for.
        (agent-log-test--log-gets (agent-log-test--line :type "progress" :cwd "/p"))
        (should (= (length callbacks) 1))
        (agent-log--ensure-rendered "s" (agent-log--buffer-metadata))
        (should (eq agent-log--render-state 'done))
        (agent-log-test--log-gets (agent-log-test--line :type "progress" :cwd "/p"))
        (should (= (length callbacks) 2))
        (let ((state agent-log--render-state))
          (dolist (err '(nil (error "Boom")))
            (funcall (cadr callbacks) err)
            (should (eq agent-log--render-state state))))))))

(defun agent-log-test--watches ()
  "Return the number of files being watched."
  (hash-table-count file-notify-descriptors))

(defun agent-log-test--wait-until (predicate)
  "Handle file notifications until PREDICATE returns non-nil, or fail."
  (let ((deadline (+ (float-time) 10)))
    (while (not (funcall predicate))
      (when (> (float-time) deadline)
        (ert-fail "Nothing was noticed in time"))
      (read-event nil nil 0.02))))

(ert-deftest agent-log-test-watcher/follows-log ()
  "The buffer follows its log, also when another file takes the log's name."
  (agent-log-test--with-open-log 'claude-code
      (agent-log-test--said 'claude-code "user" "Hello")
    (let ((watches (agent-log-test--watches)))
      (let ((agent-log-live-update t))
        (dotimes (_ 3)
          (agent-log-test--open-log 'claude-code log)
          (agent-log-refresh)
          (should (= (agent-log-test--watches) (1+ watches)))))
      (agent-log-test--write-bytes
       log (agent-log-test--said 'claude-code "assistant" "Hi") t)
      (agent-log-test--wait-until (lambda () (= 1 (agent-log-test--count "Hi\n"))))
      (dolist (text '("Clean" "Clean again"))
        (agent-log-test--write-bytes
         (concat log ".new")
         (apply #'concat
                (make-list 3 (agent-log-test--said 'claude-code "user" text))))
        (rename-file (concat log ".new") log t)
        (agent-log-test--wait-until
         (lambda () (= 3 (agent-log-test--count (concat text "\n"))))))
      (agent-log-test--write-bytes
       log (agent-log-test--said 'claude-code "assistant" "Bye") t)
      (agent-log-test--wait-until (lambda () (= 1 (agent-log-test--count "Bye\n"))))
      (agent-log-test--should-match-log)
      (should (= agent-log-test--renders 2))
      (should (= (agent-log-test--watches) (1+ watches)))
      (kill-buffer buffer)
      (should (= (agent-log-test--watches) watches)))))

(ert-deftest agent-log-test-watcher/late-event ()
  "The last event of an old watch does not end the one that replaced it.
The new watch can have the same descriptor as the old."
  (agent-log-test--with-open-log 'claude-code
      (agent-log-test--said 'claude-code "user" "Hello")
    (agent-log--start-watcher)
    (let ((old agent-log--watcher))
      (agent-log--start-watcher)
      (let ((new agent-log--watcher)
            (watches (agent-log-test--watches)))
        (setcar old (car new))
        (agent-log--handle-watch-event old 'stopped)
        (should (eq agent-log--watcher new))
        (should (= (agent-log-test--watches) watches))))))

(ert-deftest agent-log-test-watcher/log-moves ()
  "When a session's log is elsewhere, the buffer shows and follows that one."
  (agent-log-test--with-open-log 'claude-code
      (agent-log-test--said 'claude-code "user" "Hello")
    (agent-log--start-watcher)
    (let ((new (expand-file-name "new.jsonl" agent-log-test--dir)))
      (agent-log-test--write-bytes
       new (concat (agent-log-test--said 'claude-code "user" "Hello")
                   (agent-log-test--said 'claude-code "assistant" "Moved")))
      (agent-log--ensure-rendered
       "s" (agent-log-test--log-metadata 'claude-code new "Hello"))
      (should (equal agent-log--source-file new))
      (should (= (agent-log-test--count "Moved") 1))
      (agent-log-test--write-bytes
       new (agent-log-test--said 'claude-code "user" "More") t)
      (agent-log-test--wait-until (lambda () (= 1 (agent-log-test--count "More"))))
      (agent-log-test--should-match-log))))

(ert-deftest agent-log-test-watcher/catches-up ()
  "What the log got before the watch began is not missed."
  (agent-log-test--with-open-log 'claude-code
      (agent-log-test--said 'claude-code "user" "Hello")
    (agent-log-test--write-bytes
     log (agent-log-test--said 'claude-code "assistant" "Hi") t)
    (agent-log--start-watcher)
    (agent-log-test--should-match-log)
    (should (= (agent-log-test--count "## Assistant — ") 1))))

(ert-deftest agent-log-test-replace-tail ()
  "The end of the buffer and the file is replaced, or neither is touched."
  (agent-log-test--with-temp-dir
    (pcase-dolist
        (`(,buffer-text ,file-text ,old ,new ,replaced)
         '(("a\né\n" "a\né\n" "é\n" "é\nñ\n" t)
           ("a\né\n" "a\né\n" "é\n" "è\nñ\n" t)
           ("a\né\n" "a\né\n" "" "ñ\n" t)
           ("a\né\n" "a\né\n" "é\n" "é\n" t)
           ;; The buffer, or the file, ends in something else.
           ("a\ne\n" "a\né\n" "é\n" "é\nñ\n" nil)
           ("a\né\n" "a\ne\n" "é\n" "é\nñ\n" nil)
           ("\n" "a\né\n" "a\né\n" "a\né\nñ\n" nil)
           ("a\né\n" "\n" "a\né\n" "a\né\nñ\n" nil)
           ;; The file would have to become shorter.
           ("a\néé\n" "a\néé\n" "éé\n" "é\n" nil)))
      (let ((file (agent-log-test--write-file "s.md" file-text)))
        (with-temp-buffer
          (insert buffer-text)
          (setq buffer-file-name file
                agent-log--rendered-file file)
          (set-buffer-modified-p nil)
          (should (eq (agent-log--replace-tail old new) replaced))
          (should (equal (buffer-string)
                         (if replaced
                             (concat (string-remove-suffix old buffer-text) new)
                           buffer-text)))
          (should (equal (agent-log-test--file-text file)
                         (if replaced
                             (concat (string-remove-suffix old file-text) new)
                           file-text)))
          (set-buffer-modified-p nil)
          (setq buffer-file-name nil))))))

(ert-deftest agent-log-test-shared-lines ()
  "Only whole lines that both texts start with count."
  (pcase-dolist (`(,old ,new ,length)
                 '(("" "a\n" 0) ("a\n" "b\n" 0) ("a\nb\n" "a\nc\n" 2)
                   ("a\nb\n" "a\nb\nc\n" 4) ("a\nb\n" "a\nbc\n" 2)
                   ("a\nb\n" "a\n" 2) ("a\n" "a\n" 2)))
    (should (= (agent-log--shared-lines old new) length))))

(ert-deftest agent-log-test-rendered-whole-p ()
  "A render holds all of a log unless a whole line came after it."
  (agent-log-test--with-temp-dir
    (let ((log (agent-log-test--write-file
                "log.jsonl" "{\"a\":1}\n{\"b\":2}\n{\"c\"")))
      (pcase-dolist (`(,entry ,whole)
                     '(((:jsonl-size 20 :jsonl-turn 8) t)
                       ((:jsonl-size 16 :jsonl-turn 8) t)
                       ((:jsonl-size 16 :jsonl-turn nil) t)
                       ((:jsonl-size 8 :jsonl-turn 0) nil)
                       ;; The log was cut.
                       ((:jsonl-size 21 :jsonl-turn 8) nil)
                       ;; From a version that stored the size of the log.
                       ((:jsonl-size 20) t)
                       ((:jsonl-size 16) nil)
                       (nil nil)))
        (ert-info ((format "%S" entry))
          (should (eq (and (agent-log--rendered-whole-p entry log) t)
                      whole)))))))

;;;;; Pending sessions

(ert-deftest agent-log-test-pending-sessions/unrendered ()
  "Detects sessions not in the index."
  (agent-log-test--with-temp-dir
    (let* ((jsonl-content "{\"type\":\"user\"}\n")
           (jsonl-path (agent-log-test--write-file "test.jsonl" jsonl-content))
           (sessions (list (list "s1" :file jsonl-path)))
           (index (make-hash-table :test #'equal))
           (pending (agent-log--pending-sessions sessions index)))
      (should (= (length pending) 1)))))

(ert-deftest agent-log-test-pending-sessions/up-to-date ()
  "Detects up-to-date sessions."
  (agent-log-test--with-temp-dir
    (let* ((jsonl-content "{\"type\":\"user\"}\n")
           (backend
            (agent-log--make-claude
             :name "Claude" :key 'claude-code
             :directory agent-log-test--dir))
           (jsonl-path (agent-log-test--write-file "test.jsonl" jsonl-content))
           (jsonl-size (file-attribute-size (file-attributes jsonl-path)))
           (agent-log-rendered-directory
            (expand-file-name "rendered" agent-log-test--dir))
           (metadata
            (list :file jsonl-path :timestamp nil :project "/project"
                  :display "" :backend backend))
           (rendered-path (agent-log--rendered-filepath "s1" metadata))
           (sessions (list (cons "s1" metadata)))
           (index (make-hash-table :test #'equal)))
      (make-directory (file-name-directory rendered-path) t)
      (with-temp-file rendered-path
        (insert (agent-log--render-front-matter
                 "s1" jsonl-path jsonl-size backend)))
      (puthash "s1" (list :file rendered-path :jsonl-size jsonl-size) index)
      (let ((pending (agent-log--pending-sessions sessions index)))
        (should (= (length pending) 0))))))

(ert-deftest agent-log-test-pending-sessions/stale ()
  "Detects sessions where JSONL has grown since rendering."
  (agent-log-test--with-temp-dir
    (let* ((jsonl-content "{\"type\":\"user\"}\n{\"type\":\"assistant\"}\n")
           (jsonl-path (agent-log-test--write-file "test.jsonl" jsonl-content))
           (rendered-path (agent-log-test--write-file "rendered.md" "rendered"))
           (sessions (list (list "s1" :file jsonl-path)))
           (index (make-hash-table :test #'equal)))
      ;; Index claims smaller size than actual
      (puthash "s1" (list :file rendered-path :jsonl-size 10) index)
      (let ((pending (agent-log--pending-sessions sessions index)))
        (should (= (length pending) 1))))))

(ert-deftest agent-log-test-pending-sessions/missing-source-does-not-block ()
  "A stale catalog row is not renderable and does not abort other work."
  (let* ((sessions '(("missing" :file "/does/not/exist.jsonl")))
         (index (make-hash-table :test #'equal)))
    (should-not (agent-log--pending-sessions sessions index))))

(ert-deftest agent-log-test-sync-sessions/reports-render-failure ()
  "A render failure is terminal and does not report successful completion."
  (let ((session '("s1" :file "/tmp/source.jsonl"))
        result)
    (cl-letf (((symbol-function 'agent-log--active-backend-instances)
               (lambda () nil))
              ((symbol-function 'agent-log--read-all-sessions)
               (lambda (&rest _) (list session)))
              ((symbol-function 'agent-log--read-index-strict)
               (lambda () (make-hash-table :test #'equal)))
              ((symbol-function 'agent-log--validate-render-sync-plan)
               (lambda (_sessions) t))
              ((symbol-function 'agent-log--pending-sessions)
               (lambda (&rest _) (list session)))
              ((symbol-function 'agent-log--sync-next)
               (lambda (_pending _done _total finish error-callback
                        &rest _ignored)
                 (funcall error-callback session '(error "render failed"))
                 (funcall finish))))
      (agent-log-sync-sessions (lambda (status) (setq result status))))
    (should-not (plist-get result :ok))
    (should (eq (plist-get result :stage) 'render))
    (should (= (length (plist-get result :failures)) 1))))

(ert-deftest agent-log-test-sync-session/real-worker ()
  "Single-session sync returns before rendering and preserves redaction."
  (agent-log-test--with-temp-dir
    (let* ((agent-log-rendered-directory
            (expand-file-name "rendered" agent-log-test--dir))
           (agent-log--index-cache nil)
           (agent-log--index-cache-state nil)
           (agent-log-redact-extra-patterns '(("worker-secret" . "TEST")))
           (source (agent-log-test--write-file
                    "projects/session.jsonl"
                    (concat "{\"type\":\"user\",\"timestamp\":"
                            "\"2026-09-12T12:00:00Z\",\"message\":{"
                            "\"role\":\"user\",\"content\":\"worker-secret hello\"}}\n")))
           (session (list "async-test" :file source :project "/tmp/async"
                          :backend (agent-log--make-claude
                                    :name "Claude" :key 'claude-code
                                    :directory agent-log-test--dir)))
           (deadline (+ (float-time) 20))
           (callbacks 0)
           (read-index (symbol-function 'agent-log--read-index))
           heartbeat process)
      (unwind-protect
          (cl-letf (((symbol-function 'agent-log--read-index)
                     (lambda ()
                       (when (= callbacks 0)
                         (ert-fail "Index parsed in the parent Emacs"))
                       (funcall read-index)))
                    ((symbol-function 'agent-log--write-index)
                     (lambda (&rest _)
                       (ert-fail "Index serialized in the parent Emacs"))))
            (setq process
                  (agent-log--sync-session
                   session (lambda () (cl-incf callbacks))))
            (should (processp process))
            (should (= callbacks 0))
            (run-with-timer 0 nil (lambda () (setq heartbeat t)))
            (while (and (= callbacks 0) (< (float-time) deadline))
              (accept-process-output nil 0.02))
            (should heartbeat)
            (should (= callbacks 1))
            (should-not (process-live-p process))
            (let* ((entry (gethash "async-test" (agent-log--read-index)))
                   (file (plist-get entry :file))
                   (text (with-temp-buffer
                           (insert-file-contents file)
                           (buffer-string))))
              (should (string-match-p "2026-09-12_12-00" file))
              (should (string-match-p "hello" text))
              (should (string-match-p "REDACTED:TEST" text))
              (should-not (string-match-p "worker-secret" text))
              (should (= (plist-get entry :jsonl-size)
                         (file-attribute-size (file-attributes source))))
              (let ((mtime (file-attribute-modification-time (file-attributes file))))
                (agent-log--sync-session session (lambda () (cl-incf callbacks)))
                (while (and (< callbacks 2) (< (float-time) deadline))
                  (accept-process-output nil 0.02))
                (should (= callbacks 2))
                (should (equal mtime (file-attribute-modification-time
                                     (file-attributes file))))))
            (should-not (file-exists-p (car (last (process-command process))))))
        (when (and process (process-live-p process))
          (delete-process process))))))

(ert-deftest agent-log-test-render-async/log-changes-meanwhile ()
  "A render of a log that grew is published; of one that was replaced, not."
  (dolist (change '(grown replaced))
    (agent-log-test--with-temp-dir
      (let* ((agent-log-rendered-directory
              (expand-file-name "rendered" agent-log-test--dir))
             (agent-log--index-cache nil)
             (agent-log--index-cache-state nil)
             (hello (agent-log-test--said 'claude-code "user" "Hello"))
             (source (expand-file-name "session.jsonl" agent-log-test--dir))
             (session (list "changed" :file source :project "/tmp/async"
                            :backend (agent-log-test--backend 'claude-code)))
             (deadline (+ (float-time) 20))
             (callbacks 0)
             (publish (symbol-function 'agent-log--publish-worker-render))
             failure process)
        (agent-log-test--write-bytes source hello)
        (unwind-protect
            (cl-letf (((symbol-function 'agent-log--publish-worker-render)
                       (lambda (&rest args)
                         (if (eq change 'grown)
                             (agent-log-test--write-bytes source hello t)
                           (agent-log-test--write-bytes
                            (concat source ".new") (concat hello hello))
                           (rename-file (concat source ".new") source t))
                         (apply publish args))))
              (setq process
                    (agent-log--render-session-async
                     session nil nil
                     (lambda (err) (setq failure err) (cl-incf callbacks))))
              (while (and (= callbacks 0) (< (float-time) deadline))
                (accept-process-output nil 0.02))
              (should (= callbacks 1))
              (let ((entry (gethash "changed" (agent-log--read-index))))
                (if (eq change 'grown)
                    (progn
                      (should-not failure)
                      (should (= (plist-get entry :jsonl-size) (length hello)))
                      (should (= (plist-get entry :jsonl-turn) 0))
                      (should (agent-log--pending-sessions
                               (list session) (agent-log--read-index))))
                  (should (equal failure '(agent-log--source-changed)))
                  (should-not entry)))
              (should-not (file-exists-p
                           (car (last (process-command process))))))
          (when (and process (process-live-p process))
            (delete-process process)))))))

(ert-deftest agent-log-test-sync-session/quiet-unless-failure ()
  "Automatic sync echoes only failures the user may need to act on."
  (dolist (case '((nil nil nil)
                  ((agent-log--source-changed) t "replaced.*render deferred")
                  ((agent-log--render-superseded) t "superseded.*render deferred")
                  ((error "Boom") nil "Failed to render s: Boom")))
    (let ((messages nil)
          (called nil))
      (cl-letf (((symbol-function 'agent-log--render-session-async)
                 (lambda (_session _index _defer callback)
                   (funcall callback (car case))))
                ((symbol-function 'message)
                 (lambda (fmt &rest args)
                   (push (cons inhibit-message (apply #'format fmt args))
                         messages))))
        (agent-log--sync-session '("s" :file "/x") (lambda () (setq called t))))
      (should called)
      (if (null (nth 2 case))
          (should-not messages)
        (should (= (length messages) 1))
        (should (eq (car (car messages)) (nth 1 case)))
        (should (string-match-p (nth 2 case) (cdr (car messages))))))))

(ert-deftest agent-log-test-render-async/publication-conflicts ()
  "Reject new target owners, changed summaries and superseded renders."
  (dolist (conflict '(owner summary superseded worker-error index))
    (agent-log-test--with-temp-dir
      (let* ((agent-log-rendered-directory
              (expand-file-name "rendered" agent-log-test--dir))
             (agent-log--index-cache nil)
             (agent-log--index-cache-state nil)
             (source (agent-log-test--write-file "session.jsonl" ""))
             (metadata (list :file source :project "/tmp/async"
                             :backend agent-log-test--claude-backend))
             (session (cons "conflict" metadata))
             (index (make-hash-table :test #'equal))
             (agent-log-backends
              (if (eq conflict 'worker-error)
                  '((claude-code . agent-log-test-missing-feature))
                agent-log-backends))
             (deadline (+ (float-time) 20))
             (callbacks 0)
             failure process newer)
        (when (eq conflict 'summary)
          (puthash "conflict" (list :summary "Before" :summary-oneline "Before")
                   index)
          (agent-log--write-index index))
        (unwind-protect
            (progn
              (setq process
                    (agent-log--render-session-async
                     session index (not (eq conflict 'index))
                     (lambda (err) (setq failure err) (cl-incf callbacks))))
              (pcase conflict
                ('index
                 (agent-log--index-update-props "other" '(:summary "New")))
                ('owner
                 (let ((target (agent-log--rendered-filepath "conflict" metadata)))
                   (make-directory (file-name-directory target) t)
                   (with-temp-file target (insert "Unrelated file"))))
                ('summary
                 (agent-log--index-merge index "conflict" '(:summary "After"))
                 (agent-log--write-index index))
                ('superseded
                 (setq newer
                       (agent-log--render-session-async
                        session nil nil (lambda (_err) nil)))))
              (while (and (or (= callbacks 0)
                              (and newer (process-live-p newer)))
                          (< (float-time) deadline))
                (accept-process-output nil 0.02))
              (should (= callbacks 1))
              (ert-info ((format "Conflict: %s" conflict))
                (if (eq conflict 'index)
                    (progn
                      (should-not failure)
                      (should (plist-get (gethash "conflict" (agent-log--read-index))
                                         :file))
                      (should (equal (plist-get (gethash "other" (agent-log--read-index))
                                                :summary)
                                     "New")))
                  (should failure)))
              (unless (eq conflict 'index)
                (should
                 (string-match-p
                (pcase conflict
                  ('owner "belongs to another\\|owned by another")
                  ('index "index changed")
                  ('summary "summary changed")
                  ('superseded "superseded")
                  ('worker-error "Cannot open load file"))
                  (error-message-string failure))))
              (should-not
               (file-exists-p (car (last (process-command process))))))
          (dolist (worker (list process newer))
            (when (and worker (process-live-p worker))
              (delete-process worker))))))))

(ert-deftest agent-log-test-render-async/startup-failure ()
  "Process creation failure calls back once and removes private state."
  (agent-log-test--with-temp-dir
    (let* ((agent-log-rendered-directory agent-log-test--dir)
           (source (agent-log-test--write-file "session.jsonl" ""))
           (session (list "startup" :file source
                          :backend agent-log-test--claude-backend))
           (callbacks 0)
           state-file failure)
      (cl-letf (((symbol-function 'make-process)
                 (lambda (&rest arguments)
                   (setq state-file (car (last (plist-get arguments :command))))
                   (error "Cannot start worker"))))
        (agent-log--render-session-async
         session nil nil
         (lambda (err) (setq failure err) (cl-incf callbacks))))
      (should (= callbacks 1))
      (should (equal failure '(error "Cannot start worker")))
      (should-not (file-exists-p (file-name-directory state-file))))))

(ert-deftest agent-log-test-render-async/concurrent-sessions ()
  "Concurrent sessions both publish without losing either index entry."
  (agent-log-test--with-temp-dir
    (let* ((agent-log-rendered-directory agent-log-test--dir)
           (agent-log--index-cache nil)
           (agent-log--index-cache-state nil)
           (source (agent-log-test--write-file "session.jsonl" ""))
           (metadata (list :file source :backend agent-log-test--claude-backend))
           (deadline (+ (float-time) 20))
           results)
      (dolist (sid '("first" "second"))
        (agent-log--render-session-async
         (cons sid metadata) nil nil
         (lambda (err) (push (cons sid err) results))))
      (while (and (< (length results) 2) (< (float-time) deadline))
        (accept-process-output nil 0.02))
      (should (= (length results) 2))
      (should-not (cdr (assoc "first" results)))
      (should-not (cdr (assoc "second" results)))
      (let ((index (agent-log--read-index-strict)))
        (should (= (hash-table-count (agent-log--read-index)) 2))
        (dolist (sid '("first" "second"))
          (should (file-exists-p (plist-get (gethash sid index) :file))))))))

(ert-deftest agent-log-test-sync-index/preserves-newer-render ()
  "Deferred archive publication preserves a concurrent sync and summary."
  (agent-log-test--with-temp-dir
    (let ((agent-log-rendered-directory agent-log-test--dir)
          (agent-log--index-cache nil)
          (agent-log--index-cache-state nil)
          (baseline (make-hash-table :test #'equal))
          (working (make-hash-table :test #'equal))
          (fresh (make-hash-table :test #'equal)))
      (puthash "raced" '(:file "old.md" :jsonl-size 1) baseline)
      (puthash "raced" '(:file "archive.md" :jsonl-size 2) working)
      (puthash "raced" '(:file "newer.md" :jsonl-size 3) fresh)
      (puthash "normal" '(:file "normal.md" :jsonl-size 4 :jsonl-turn 2) working)
      (puthash "normal" '(:summary "Concurrent summary") fresh)
      (agent-log--write-index fresh)
      (agent-log--commit-sync-index
       working '(("raced") ("normal")) baseline)
      (let ((result (agent-log--read-index-strict)))
        (should (equal (gethash "raced" result) (gethash "raced" fresh)))
        (should (equal (agent-log--render-fields (gethash "normal" result))
                       '(:file "normal.md" :jsonl-size 4 :jsonl-turn 2)))
        (should (equal (plist-get (gethash "normal" result) :summary)
                       "Concurrent summary"))))))

;;;;; Preserve order table

(ert-deftest agent-log-test-preserve-order-table/metadata ()
  "Returns metadata with identity sort functions."
  (let ((table (agent-log--preserve-order-table '("a" "b" "c"))))
    (let ((meta (funcall table "" nil 'metadata)))
      (should (equal (car meta) 'metadata))
      (should (assq 'display-sort-function (cdr meta)))
      (should (assq 'cycle-sort-function (cdr meta))))))

;;;;; Completion candidates

(ert-deftest agent-log-test-completing-read/launch-buffer-killed ()
  "Completion can restore its context after the launching buffer is killed."
  (dolist (prompt '("Project: " "Session: "))
    (let ((origin (generate-new-buffer " *agent-log-test-origin*"))
          context)
      (unwind-protect
          (with-current-buffer origin
            (cl-letf (((symbol-function 'completing-read)
                       (lambda (_prompt table &rest _)
                         (setq context (current-buffer))
                         (kill-buffer origin)
                         ;; Emacs restores this buffer after reading input.
                         (set-buffer context)
                         (car (all-completions "" table)))))
              (should (equal (agent-log--completing-read prompt '("chosen"))
                             "chosen"))))
        (when (buffer-live-p origin)
          (kill-buffer origin)))
      (should-not (buffer-live-p context)))))

(ert-deftest agent-log-test-completing-read/quit-cleans-context ()
  "Quitting completion releases its context and preserves the caller."
  (with-temp-buffer
    (let ((origin (current-buffer))
          context)
      (cl-letf (((symbol-function 'completing-read)
                 (lambda (&rest _)
                   (setq context (current-buffer))
                   (signal 'quit nil))))
        (should (eq (condition-case nil
                        (agent-log--completing-read "Session: " '("chosen"))
                      (quit 'quit))
                    'quit)))
      (should (eq (current-buffer) origin))
      (should (buffer-live-p origin))
      (should-not (buffer-live-p context)))))

(ert-deftest agent-log-test-browse-sessions/kicks-sweep-for-missing-summary ()
  "Grouped browsing starts a background sweep for raw unsummarized candidates."
  (agent-log-test--with-temp-dir
    (let* ((jsonl-path (agent-log-test--write-file
                        "session.jsonl"
                        "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n"))
           (session (list "s1"
                          :file jsonl-path
                          :timestamp 1700000000000
                          :project "/tmp/project"
                          :display "Hello"))
           (sessions (list session))
           (index (make-hash-table :test #'equal))
           (agent-log-group-by-project t)
           (agent-log-auto-summarize-sessions t)
           (agent-log-auto-summarize-sweep-interval 900)
           (agent-log-auto-summarize-sweep-limit 7)
           (agent-log--summary-workers (make-hash-table :test #'equal))
           (agent-log--summarize-active nil)
           (agent-log--summarize-blocked-reason nil)
           (orig-require (symbol-function 'require))
           kicked-limit
           kicked-ids
           opened)
      (cl-letf (((symbol-function 'require)
                 (lambda (feature &optional filename noerror)
                   (if (eq feature 'gptel)
                       t
                     (funcall orig-require feature filename noerror))))
                ((symbol-function 'agent-log--active-backend-instances)
                 (lambda () nil))
                ((symbol-function 'agent-log--read-all-sessions)
                 (lambda () sessions))
                ((symbol-function 'agent-log--read-index)
                 (lambda () index))
                ((symbol-function 'run-at-time)
                 (lambda (&rest args) (cons 'timer args)))
                ((symbol-function 'agent-log--spawn-summary-sweep-worker)
                 (lambda (limit &optional session-ids)
                   (setq kicked-limit limit
                         kicked-ids session-ids)))
                ((symbol-function 'agent-log--completing-read)
                 (lambda (_prompt collection)
                   (if (consp (car collection))
                       (caar collection)
                     (car collection))))
                ((symbol-function 'agent-log--open-rendered)
                 (lambda (session-id _metadata) (setq opened session-id))))
        (agent-log-browse-sessions)
        (should (= kicked-limit 7))
        (should (equal kicked-ids '("s1")))
        (should (equal opened "s1"))))))

(ert-deftest agent-log-test-build-candidates/displays-sort-timestamp ()
  "Displayed dates follow the selected chronology, including missing files."
  (agent-log-test--with-temp-dir
    (let* ((old-file (agent-log-test--write-file "old.jsonl" "{}\n"))
           (new-file (agent-log-test--write-file "new.jsonl" "{}\n"))
           (sessions (list (list "created-newer" :timestamp 300000
                                 :file old-file :display "First")
                           (list "modified-newer" :timestamp 60000
                                 :file new-file :display "Second")
                           (list "missing" :timestamp 180000
                                 :file (expand-file-name "missing.jsonl"
                                                         agent-log-test--dir)
                                 :display "Third"))))
      (set-file-times old-file (seconds-to-time 120))
      (set-file-times new-file (seconds-to-time 240))
      (cl-letf (((symbol-function 'agent-log--read-index)
                 (lambda () (make-hash-table :test #'equal))))
        (dolist (case '((creation-time ("created-newer" "missing" "modified-newer")
                                      (300000 180000 60000))
                        (modification-time ("modified-newer" "missing" "created-newer")
                                           (240000 180000 120000))))
          (let* ((agent-log-session-sort-key (car case))
                 (candidates (agent-log--build-candidates
                              (agent-log--sort-sessions sessions))))
            (should (equal (mapcar #'cadr candidates) (cadr case)))
            (cl-loop for candidate in candidates
                     for timestamp in (caddr case)
                     do (should (string-match-p
                                 (regexp-quote
                                  (agent-log--format-epoch-ms timestamp))
                                 (car candidate))))))))))

(ert-deftest agent-log-test-build-candidates/catalog-activity-survives-rewrite ()
  "Bulk file rewrites do not replace the conversation's recorded activity."
  (agent-log-test--with-temp-dir
    (let* ((first (agent-log-test--write-file "first.jsonl" "{}\n"))
           (second (agent-log-test--write-file "second.jsonl" "{}\n"))
           (agent-log-session-sort-key 'modification-time)
           (backend (agent-log--make-codex :name "Codex" :key 'codex))
           (threads `(((id . "older") (path . ,first)
                       (createdAt . 120) (updatedAt . 180))
                      ((id . "newer") (path . ,second)
                       (createdAt . 60) (updatedAt . 240)))))
      (set-file-times first (seconds-to-time 1000000))
      (set-file-times second (seconds-to-time 1000000))
      (cl-letf (((symbol-function 'agent-log--read-index)
                 (lambda () (make-hash-table :test #'equal)))
                ((symbol-function 'agent-log-codex--thread-list)
                 (lambda (_backend) threads)))
        (let ((candidates (agent-log--build-candidates
                           (agent-log--sort-sessions
                            (agent-log--read-sessions backend)))))
          (should (equal (mapcar #'cadr candidates) '("newer" "older")))
          (cl-loop for candidate in candidates
                   for timestamp in '(240000 180000)
                   do (should (string-match-p
                               (regexp-quote
                                (agent-log--format-epoch-ms timestamp))
                               (car candidate)))))))))

(ert-deftest agent-log-test-build-candidates/includes-session-size ()
  "Includes a human-readable session file size column."
  (agent-log-test--with-temp-dir
    (let* ((jsonl-path (agent-log-test--write-file
                        "session.jsonl"
                        (make-string 2048 ?x)))
           (sessions (list (list "s1"
                                  :file jsonl-path
                                  :timestamp nil
                                  :project "/tmp/project"
                                  :display "Hello"))))
      (cl-letf (((symbol-function 'agent-log--read-index)
                 (lambda () (make-hash-table :test #'equal)))
                ((symbol-function 'image-type-available-p)
                 (lambda (_type) nil))
                ((symbol-function 'frame-width)
                 (lambda (&optional _frame) 100)))
        (should (string-match-p
                 (rx "unknown" (+ space) "project" (+ space) "2k"
                     (+ space) "\"Hello\"")
                 (caar (agent-log--build-candidates sessions))))))))

(ert-deftest agent-log-test-build-candidates/caches-session-size ()
  "Reads source file metadata once per session while building candidates."
  (agent-log-test--with-temp-dir
    (let* ((jsonl-path (agent-log-test--write-file
                        "session.jsonl"
                        (make-string 2048 ?x)))
           (sessions (list (list "s1"
                                  :file jsonl-path
                                  :timestamp nil
                                  :project "/tmp/project"
                                  :display "Hello")))
           (orig-file-attributes (symbol-function 'file-attributes))
           (calls 0))
      (cl-letf (((symbol-function 'agent-log--read-index)
                 (lambda () (make-hash-table :test #'equal)))
                ((symbol-function 'image-type-available-p)
                 (lambda (_type) nil))
                ((symbol-function 'frame-width)
                 (lambda (&optional _frame) 100))
                ((symbol-function 'file-attributes)
                 (lambda (&rest args)
                   (cl-incf calls)
                   (apply orig-file-attributes args))))
        (agent-log--build-candidates sessions)
        (should (= calls 1))))))

(ert-deftest agent-log-test-svg-icon/does-not-select-a-window ()
  "Constructing an icon does not select a window or run its hooks."
  (cl-letf (((symbol-function 'image-type-available-p)
             (lambda (_type) t))
            ((symbol-function 'face-foreground)
             (lambda (&rest _args) "#000000"))
            ((symbol-function 'frame-char-height)
             (lambda (&optional _frame) 16))
            ((symbol-function 'create-image)
             (lambda (&rest _args) 'image))
            ((symbol-function 'select-window)
             (lambda (&rest _args)
               (ert-fail "Icon construction selected a window"))))
    (should (stringp (agent-log--svg-icon
                      "<svg fill=\"currentColor\"></svg>")))))

(ert-deftest agent-log-test-build-candidates/renders-one-icon-per-backend ()
  "Render each backend icon once rather than once per session row."
  (let* ((sessions
          `(("c1" :display "one" :timestamp 1700000000000
             :project "/tmp/p" :file "/tmp/c1.jsonl"
             :backend ,agent-log-claude--instance)
            ("c2" :display "two" :timestamp 1700000000000
             :project "/tmp/p" :file "/tmp/c2.jsonl"
             :backend ,agent-log-claude--instance)
            ("x1" :display "three" :timestamp 1700000000000
             :project "/tmp/p" :file "/tmp/x1.jsonl"
             :backend ,agent-log-codex--instance)))
         (calls 0)
         (agent-log-live-session-info-table-function nil)
         (agent-log-live-session-info-function nil))
    (cl-letf (((symbol-function 'agent-log--read-index)
               (lambda () (make-hash-table :test #'equal)))
              ((symbol-function 'agent-log--session-size-label)
               (lambda (_meta) "1k"))
              ((symbol-function 'agent-log--backend-icon)
               (lambda (_backend) (cl-incf calls) "I"))
              ((symbol-function 'image-type-available-p)
               (lambda (_type) t))
              ((symbol-function 'frame-width)
               (lambda (&optional _frame) 100)))
      (should (= (length (agent-log--build-candidates sessions)) 3))
      (should (= calls 2)))))

;;;;; Claude current-buffer session detection

(ert-deftest agent-log-test-claude-current-buffer-session-file/visible-text ()
  "Matches visible Claude terminal text before the project mtime fallback."
  (agent-log-test--with-temp-dir
    (let* ((dir "/tmp/project")
           (line "Now let me read the remaining affected files")
           (current-file (agent-log-test--write-file
                          "claude-project/current.jsonl"
                          (format
                           "{\"message\":{\"content\":\"%s\"}}\n"
                           line)))
           (latest-file (agent-log-test--write-file
                         "claude-project/latest.jsonl"
                         "{\"message\":{\"content\":\"unrelated newer session\"}}\n"))
           (session-dir (file-name-directory current-file)))
      (set-file-times current-file (seconds-to-time 100))
      (set-file-times latest-file (seconds-to-time 200))
      (with-temp-buffer
        (insert "⏺ " line "\n")
        (cl-letf (((symbol-function 'claude-code--extract-directory-from-buffer-name)
                   (lambda (_buffer-name) dir))
                  ((symbol-function 'agent-log-claude--find-project-session-dir)
                   (lambda (_directory) session-dir)))
          (should (equal (agent-log--current-buffer-session-file
                          agent-log-test--claude-backend)
                         current-file)))))))

(ert-deftest agent-log-test-claude-current-buffer-session-file/visible-text-score ()
  "Uses combined visible Claude snippets when no single line is unique."
  (agent-log-test--with-temp-dir
    (let* ((dir "/tmp/project")
           (line-a "shared patch hunk about writing moves.json with UTF-8 encoding")
           (line-b "shared patch hunk about writing moves-summary with UTF-8 encoding")
           (current-file (agent-log-test--write-file
                          "claude-project/current.jsonl"
                          (format "%s\n%s\n" line-a line-b)))
           (other-a-file (agent-log-test--write-file
                          "claude-project/other-a.jsonl"
                          (concat line-a "\n")))
           (other-b-file (agent-log-test--write-file
                          "claude-project/other-b.jsonl"
                          (concat line-b "\n")))
           (latest-file (agent-log-test--write-file
                         "claude-project/latest.jsonl"
                         "unrelated newer session\n"))
           (session-dir (file-name-directory current-file)))
      (set-file-times current-file (seconds-to-time 100))
      (set-file-times other-a-file (seconds-to-time 150))
      (set-file-times other-b-file (seconds-to-time 175))
      (set-file-times latest-file (seconds-to-time 200))
      (with-temp-buffer
        (insert line-a "\n" line-b "\n")
        (cl-letf (((symbol-function 'claude-code--extract-directory-from-buffer-name)
                   (lambda (_buffer-name) dir))
                  ((symbol-function 'agent-log-claude--find-project-session-dir)
                   (lambda (_directory) session-dir)))
          (should (equal (agent-log--current-buffer-session-file
                          agent-log-test--claude-backend)
                         current-file)))))))

(ert-deftest agent-log-test-claude-current-buffer-session-file/short-assistant-line ()
  "Uses short Claude assistant prompt lines as visible session evidence."
  (agent-log-test--with-temp-dir
    (let* ((dir "/tmp/project")
           (line "Now gather.py encoding fixes:")
           (current-file (agent-log-test--write-file
                          "claude-project/current.jsonl"
                          (concat line "\n")))
           (latest-file (agent-log-test--write-file
                         "claude-project/latest.jsonl"
                         "unrelated newer session\n"))
           (session-dir (file-name-directory current-file)))
      (set-file-times current-file (seconds-to-time 100))
      (set-file-times latest-file (seconds-to-time 200))
      (with-temp-buffer
        (insert "⏵⏵ auto mode on (shift+tab to cycle) · ← for agents\n")
        (insert "⏺ " line "\n")
        (cl-letf (((symbol-function 'claude-code--extract-directory-from-buffer-name)
                   (lambda (_buffer-name) dir))
                  ((symbol-function 'agent-log-claude--find-project-session-dir)
                   (lambda (_directory) session-dir)))
          (should (equal (agent-log--current-buffer-session-file
                          agent-log-test--claude-backend)
                         current-file)))))))

;;;;; Codex backend

(require 'agent-log-codex)

(defvar codex-terminal-backend)

(defvar agent-log-test--codex-backend agent-log-codex--instance
  "Codex backend instance for use in tests.")

;;;;;; Session discovery

(ert-deftest agent-log-test-codex-read-sessions/uses-canonical-thread-list ()
  "Uses Codex's interactive thread catalog, never raw rollout membership."
  (agent-log-test--with-temp-dir
    (let* ((parent-id "019df82b-8607-7231-a491-e57316e4fa02")
           (other-id "019df82b-8607-7231-a491-e57316e4fa03")
           (raw-only-id "019df82b-8607-7231-a491-e57316e4fa04")
           (project "/Users/me/onboarding")
           (parent-file
            (agent-log-test--write-file
             (concat "sessions/2026/05/06/rollout-2026-05-06T00-00-00-"
                     parent-id ".jsonl")
             "{\"type\":\"session_meta\"}\n"))
           (other-file
            (agent-log-test--write-file
             (concat "sessions/2026/05/07/rollout-2026-05-07T00-00-00-"
                     other-id ".jsonl")
             "{\"type\":\"session_meta\"}\n"))
           (_raw-only-file
            (agent-log-test--write-file
             (concat "sessions/2026/05/08/rollout-2026-05-08T00-00-00-"
                     raw-only-id ".jsonl")
             "{\"type\":\"session_meta\"}\n"))
           (backend
            (agent-log--make-codex
             :name "Codex"
             :key 'codex
             :directory agent-log-test--dir
             :rendered-directory (expand-file-name "rendered"
                                                   agent-log-test--dir)))
           (threads
            `(((id . ,parent-id)
               (path . ,parent-file)
               (preview . "Real first prompt")
               (cwd . ,project)
               (createdAt . 1778025600)
               (updatedAt . 1778025700)
               (source . "vscode"))
              ((id . ,other-id)
               (path . ,other-file)
               (preview . "Another real prompt")
               (cwd . ,project)
               (createdAt . 1778112000)
               (updatedAt . 1778112100)
               (source . "cli")))))
      (cl-letf (((symbol-function 'agent-log-codex--thread-list)
                 (lambda (actual-backend)
                   (should (eq actual-backend backend))
                   threads)))
        (let ((sessions (agent-log--read-sessions backend)))
          (should (equal (mapcar #'car sessions)
                         (list other-id parent-id)))
          (should-not (assoc raw-only-id sessions))
          (should (equal (plist-get (cdr (assoc parent-id sessions)) :display)
                         "Real first prompt"))
          (should (equal (plist-get (cdr (assoc parent-id sessions)) :file)
                         parent-file))
          (should (= (plist-get (cdr (assoc parent-id sessions)) :timestamp)
                     1778025600000)))))))

(ert-deftest agent-log-test-codex-thread-list/matches-native-wire-contract ()
  "Uses native Resume's indexed listing contract from the active home."
  (let* ((backend
          (agent-log--make-codex
           :name "Codex" :key 'codex :directory "/unused/.codex"))
         (effective-home "/tmp/active-codex-home/")
         calls
         spawned-environment)
    (cl-letf (((symbol-function 'agent-log-codex--effective-home)
               (lambda (_backend) effective-home))
              ((symbol-function 'make-process)
               (lambda (&rest _args)
                 (setq spawned-environment process-environment)
                 'fake-process))
              ((symbol-function 'agent-log-codex--stop-catalog-process)
               (lambda (&rest _args) nil))
              ((symbol-function 'agent-log-codex--catalog-request)
               (lambda (_process request-id method params)
                 (push (list request-id method params) calls)
                 (pcase method
                   ("initialize" '((serverInfo . ((name . "codex")))))
                   ("thread/list"
                    (if (null (alist-get 'cursor params))
                        '((data . [((id . "one"))])
                          (nextCursor . "page-2"))
                      '((data . [((id . "one")) ((id . "two"))])
                        (nextCursor . nil))))))))
      (should (equal (mapcar (lambda (thread) (alist-get 'id thread))
                             (agent-log-codex--home-threads effective-home t))
                     '("one" "two"))))
    (setq calls (nreverse calls))
    (should (equal (mapcar #'cadr calls)
                   '("initialize" "thread/list" "thread/list")))
    (let ((first-page (nth 2 (nth 1 calls)))
          (second-page (nth 2 (nth 2 calls))))
      (should (equal (mapcar #'car first-page)
                     '(limit sortKey sortDirection useStateDbOnly)))
      (should (equal (alist-get 'sortKey first-page) "updated_at"))
      (should (equal (alist-get 'sortDirection first-page) "desc"))
      (should (eq (alist-get 'useStateDbOnly first-page) t))
      (should (equal (mapcar #'car second-page)
                     '(limit sortKey sortDirection useStateDbOnly cursor)))
      (should (eq (alist-get 'useStateDbOnly second-page) t))
      (should (equal (alist-get 'cursor second-page) "page-2")))
    (should (member "CODEX_HOME=/tmp/active-codex-home"
                    spawned-environment))))

(ert-deftest agent-log-test-codex-thread-list/repairs-empty-index-in-background ()
  "Return an empty index immediately while starting its repair."
  (let ((backend
         (agent-log--make-codex
          :name "Codex" :key 'codex :directory "/unused/.codex"))
        calls
        repair-home)
    (cl-letf (((symbol-function 'agent-log-codex--effective-home)
               (lambda (_backend) "/tmp/active-codex-home/"))
              ((symbol-function 'agent-log-codex--cached-home-threads)
               (lambda (_home)
                 (push 'cache calls)
                 nil))
              ((symbol-function 'agent-log-codex--maybe-start-catalog-repair)
               (lambda (home) (setq repair-home home))))
      (should-not (agent-log-codex--thread-list backend)))
    (should (equal calls '(cache)))
    (should (equal repair-home "/tmp/active-codex-home/"))))

(ert-deftest agent-log-test-codex-thread-list/never-contacts-app-server ()
  "Use the persistent cache without starting a synchronous catalog process."
  (let ((backend
         (agent-log--make-codex
          :name "Codex" :key 'codex :directory "/unused/.codex")))
    (cl-letf (((symbol-function 'agent-log-codex--effective-home)
               (lambda (_backend) "/nonexistent/codex-home/"))
              ((symbol-function 'agent-log-codex--cached-home-threads)
               (lambda (_home) '(((id . "cached")))))
              ((symbol-function 'agent-log-codex--home-threads)
               (lambda (&rest _args)
                 (ert-fail "browse path contacted app-server"))))
      (should (equal (agent-log-codex--thread-list backend)
                     '(((id . "cached"))))))))

(ert-deftest agent-log-test-codex-thread-list/refreshes-resumed-activity ()
  "Appending to a known transcript refreshes the cached activity dates."
  (agent-log-test--with-temp-dir
    (let* ((home (file-name-as-directory agent-log-test--dir))
           (file (agent-log-test--write-file "session.jsonl" "{}\n"))
           (cache (agent-log-test--write-file "agent-log-thread-catalog.json"
                                             "{}\n"))
           (backend (agent-log--make-codex :name "Codex" :key 'codex))
           (threads `(((id . "existing") (path . ,file))))
           (repairs 0))
      (set-file-times file (seconds-to-time 100))
      (set-file-times cache (seconds-to-time 200))
      (cl-letf (((symbol-function 'agent-log-codex--effective-home)
                 (lambda (_backend) home))
                ((symbol-function 'agent-log-codex--cached-home-threads)
                 (lambda (_home) threads))
                ((symbol-function 'agent-log-codex--maybe-start-catalog-repair)
                 (lambda (_home) (cl-incf repairs))))
        (should (equal (agent-log-codex--thread-list backend) threads))
        (should (zerop repairs))
        (write-region "{}\n" nil file t 'silent)
        (should (equal (agent-log-codex--thread-list backend) threads))
        (should (= repairs 1))))))

(ert-deftest agent-log-test-codex-catalog-cache/roundtrip ()
  "Read the detached helper's atomically written persistent cache."
  (agent-log-test--with-temp-dir
    (let* ((home (file-name-as-directory agent-log-test--dir))
           (cache (agent-log-codex--catalog-cache-file home))
           (process-environment
            (cons (concat "AGENT_LOG_CODEX_CACHE=" cache)
                  process-environment))
           (agent-log-codex--thread-caches (make-hash-table :test #'equal))
           (threads '(((id . "one")) ((id . "two")))))
      (agent-log-codex-repair--write-cache threads)
      (should (file-readable-p cache))
      (should (equal (agent-log-codex--cached-home-threads home) threads))
      (should (equal (agent-log-codex--cached-home-threads home) threads)))))

(ert-deftest agent-log-test-codex-thread-list/repairs-stale-index-in-background ()
  "Return a stale index immediately while starting its repair.
Codex indexes a thread when its session closes, so a session whose
process was killed instead leaves an unindexed rollout on disk.  An
index that is stale rather than empty must trigger a non-blocking repair."
  (agent-log-test--with-temp-dir
    (let* ((home (file-name-as-directory
                  (expand-file-name "home" agent-log-test--dir)))
           (backend
            (agent-log--make-codex
             :name "Codex" :key 'codex :directory "/unused/.codex"))
           (unindexed "019fddcf-164d-7ec1-8e33-7ee2677f8454")
           calls
           repair-home)
      (agent-log-test--write-file
       (concat "home/sessions/2026/08/07/rollout-2026-08-07T16-59-24-"
               unindexed ".jsonl")
       "{}\n")
      (cl-letf (((symbol-function 'agent-log-codex--effective-home)
                 (lambda (_backend) home))
                ((symbol-function 'agent-log-codex--cached-home-threads)
                 (lambda (_home)
                   (push 'cache calls)
                   '(((id . "indexed")))))
                ((symbol-function 'agent-log-codex--maybe-start-catalog-repair)
                 (lambda (repair) (setq repair-home repair))))
        (should (equal (mapcar (lambda (thread) (alist-get 'id thread))
                               (agent-log-codex--thread-list backend))
                       '("indexed"))))
      (should (equal calls '(cache)))
      (should (equal repair-home home)))))

(ert-deftest agent-log-test-codex-catalog-repair/cools-down-per-rollout ()
  "Do not restart a background repair on every session browse."
  (let ((agent-log-codex--catalog-repairs
         (make-hash-table :test #'equal))
        (agent-log-codex-catalog-repair-cooldown 300)
        calls)
    (cl-letf (((symbol-function 'agent-log-codex--newest-rollout-id)
               (lambda (_home) "rollout-1"))
              ((symbol-function 'agent-log-codex--start-catalog-repair)
               (lambda (home rollout)
                 (push (list home rollout) calls)
                 (puthash home (list :rollout rollout
                                     :started (float-time))
                          agent-log-codex--catalog-repairs))))
      (agent-log-codex--maybe-start-catalog-repair "/tmp/home/")
      (agent-log-codex--maybe-start-catalog-repair "/tmp/home/")
      (should (equal calls '(("/tmp/home/" "rollout-1")))))))

(ert-deftest agent-log-test-codex-catalog-repair/does-not-overlap-rollouts ()
  "Keep one repair per home even when a newer rollout appears."
  (let ((agent-log-codex--catalog-repairs (make-hash-table :test #'equal))
        calls)
    (puthash "/tmp/home/"
             '(:rollout "rollout-1" :started 0 :process active-process)
             agent-log-codex--catalog-repairs)
    (cl-letf (((symbol-function 'processp) (lambda (_object) t))
              ((symbol-function 'process-live-p) (lambda (_process) t))
              ((symbol-function 'agent-log-codex--newest-rollout-id)
               (lambda (_home) "rollout-2"))
              ((symbol-function 'agent-log-codex--start-catalog-repair)
               (lambda (&rest args) (push args calls))))
      (agent-log-codex--maybe-start-catalog-repair "/tmp/home/"))
    (should-not calls)))

(ert-deftest agent-log-test-codex-catalog-repair/helper-handshake-order ()
  "Initialize fully before the detached helper requests a repair."
  (let (calls)
    (cl-letf (((symbol-function 'make-process)
               (lambda (&rest _args) 'fake-process))
              ((symbol-function 'agent-log-codex-repair--request)
               (lambda (_process _id method _params) (push method calls)))
              ((symbol-function 'agent-log-codex-repair--notify-initialized)
               (lambda (_process) (push "initialized" calls)))
              ((symbol-function 'agent-log-codex-repair--thread-list)
               (lambda (_process) (push "thread/list" calls) nil))
              ((symbol-function 'agent-log-codex-repair--validate-catalog)
               #'identity)
              ((symbol-function 'agent-log-codex-repair--write-cache) #'ignore)
              ((symbol-function 'process-live-p) (lambda (_process) nil))
              ((symbol-function 'process-buffer) (lambda (_process) nil)))
      (agent-log-codex-repair-run))
    (should (equal (nreverse calls)
                   '("initialize" "initialized" "thread/list")))))

(ert-deftest agent-log-test-codex-catalog-repair/detaches-output-and-timeout ()
  "Keep archive scan output and timeout enforcement outside Emacs."
  (let ((agent-log-codex--catalog-repairs
         (make-hash-table :test #'equal))
        process-args
        located-library)
    (cl-letf (((symbol-function 'executable-find)
               (lambda (program)
                 (and (equal program "timeout") "/usr/bin/timeout")))
              ((symbol-function 'locate-library)
               (lambda (_library) (setq located-library
                                         "/tmp/agent-log-codex.el")))
              ((symbol-function 'file-readable-p) (lambda (_file) t))
              ((symbol-function 'make-process)
               (lambda (&rest args)
                 (setq process-args args)
                 'fake-process))
              ((symbol-function 'process-put) #'ignore))
      (agent-log-codex--start-catalog-repair "/tmp/home/" "rollout-1"))
    (let ((command (plist-get process-args :command)))
      (should (equal (car command) "/bin/sh"))
      (should (string-match-p ">/dev/null 2>&1" (nth 2 command)))
      (should (string-match-p "--kill-after=5s" (nth 2 command)))
      (should (member "/usr/bin/timeout" command))
      (should (member "120s" command))
      (should (member "/tmp/agent-log-codex-repair.el" command)))
    (should located-library)
    (should-not (plist-member process-args :filter))))

(ert-deftest agent-log-test-codex-catalog-repair/rejects-incomplete-cache ()
  "Do not replace a good cache when repair omits its triggering rollout."
  (let ((process-environment
         (cons "AGENT_LOG_EXPECTED_ROLLOUT=expected" process-environment)))
    (should-error
     (agent-log-codex-repair--validate-catalog '(((id . "other"))))
     :type 'error)
    (should (equal
             (agent-log-codex-repair--validate-catalog
              '(((id . "expected"))))
             '(((id . "expected")))))))

(ert-deftest agent-log-test-codex-catalog-repair/scans-once-then-paginates-index ()
  "Repair once, paginate indexed state, and deduplicate moving pages."
  (let (calls)
    (cl-letf (((symbol-function 'agent-log-codex-repair--request)
               (lambda (_process _id _method params)
                 (push params calls)
                 (cond
                  ((eq (alist-get 'useStateDbOnly params) :json-false)
                   '((data . []) (nextCursor . nil)))
                  ((null (alist-get 'cursor params))
                   '((data . [((id . "one"))]) (nextCursor . "page-2")))
                  (t
                   '((data . [((id . "one")) ((id . "two"))])
                     (nextCursor . nil)))))))
      (should (equal
               (mapcar (lambda (thread) (alist-get 'id thread))
                       (agent-log-codex-repair--thread-list 'fake-process))
               '("one" "two"))))
    (should (equal (mapcar (lambda (params)
                            (alist-get 'useStateDbOnly params))
                          (nreverse calls))
                   '(:json-false t t)))))

(ert-deftest agent-log-test-codex-thread-list/keeps-a-current-index ()
  "Skips the rollout repair when the index already covers the newest rollout."
  (agent-log-test--with-temp-dir
    (let* ((home (file-name-as-directory
                  (expand-file-name "home" agent-log-test--dir)))
           (backend
            (agent-log--make-codex
             :name "Codex" :key 'codex :directory "/unused/.codex"))
           (newest "019fddcf-164d-7ec1-8e33-7ee2677f8454")
           calls)
      (agent-log-test--write-file
       (concat "home/sessions/2026/08/07/rollout-2026-08-07T16-59-24-"
               newest ".jsonl")
       "{}\n")
      (cl-letf (((symbol-function 'agent-log-codex--effective-home)
                 (lambda (_backend) home))
                ((symbol-function 'agent-log-codex--cached-home-threads)
                 (lambda (_home)
                   (push 'cache calls)
                   `(((id . ,newest)))))
                ((symbol-function 'agent-log-codex--maybe-start-catalog-repair)
                 (lambda (_home) (push 'repair calls))))
        (should (equal (mapcar (lambda (thread) (alist-get 'id thread))
                               (agent-log-codex--thread-list backend))
                       (list newest))))
      (should (equal calls '(cache))))))

(ert-deftest agent-log-test-codex-thread-list/ignores-unindexed-subagent-rollouts ()
  "Skips the rollout repair when only subagent rollouts are unindexed.
Codex never lists subagent threads, so a subagent rollout newer than
every indexed thread must not make the index look stale; otherwise every
catalog read would pay for a repair that cannot add it."
  (agent-log-test--with-temp-dir
    (let* ((home (file-name-as-directory
                  (expand-file-name "home" agent-log-test--dir)))
           (backend
            (agent-log--make-codex
             :name "Codex" :key 'codex :directory "/unused/.codex"))
           (parent "019fddcf-164d-7ec1-8e33-7ee2677f8454")
           (subagent "019fddcf-2f00-7ec1-8e33-7ee2677f8455")
           calls)
      (agent-log-test--write-file
       (concat "home/sessions/2026/08/07/rollout-2026-08-07T16-59-24-"
               parent ".jsonl")
       (concat "{\"type\":\"session_meta\",\"payload\":{\"id\":\""
               parent "\",\"source\":\"cli\"}}\n"))
      (agent-log-test--write-file
       (concat "home/sessions/2026/08/07/rollout-2026-08-07T17-05-00-"
               subagent ".jsonl")
       (concat "{\"type\":\"session_meta\",\"payload\":{\"id\":\""
               subagent "\",\"source\":{\"subagent\":{\"thread_spawn\":"
               "{\"parent_thread_id\":\"" parent "\"}}},"
               "\"thread_source\":\"subagent\"}}\n"))
      (cl-letf (((symbol-function 'agent-log-codex--effective-home)
                 (lambda (_backend) home))
                ((symbol-function 'agent-log-codex--cached-home-threads)
                 (lambda (_home)
                   (push 'cache calls)
                   `(((id . ,parent)))))
                ((symbol-function 'agent-log-codex--maybe-start-catalog-repair)
                 (lambda (_home) (push 'repair calls))))
        (should (equal (mapcar (lambda (thread) (alist-get 'id thread))
                               (agent-log-codex--thread-list backend))
                       (list parent))))
      (should (equal calls '(cache))))))

(ert-deftest agent-log-test-codex-thread-list/keeps-every-native-thread ()
  "Threads native Resume would list are never filtered out by Agent Log.
The catalog is the membership authority, so unfamiliar source kinds and
archived threads must survive."
  (let ((backend
         (agent-log--make-codex
          :name "Codex" :key 'codex :directory "/unused/.codex")))
    (cl-letf (((symbol-function 'agent-log-codex--effective-home)
               (lambda (_backend) "/tmp/active-codex-home/"))
              ((symbol-function 'agent-log-codex--cached-home-threads)
               (lambda (_home)
                 '(((id . "cli-thread") (source . "cli"))
                   ((id . "vscode-thread") (source . "vscode"))
                   ((id . "future-thread") (source . "mystery"))
                   ((id . "archived-thread") (source . "cli")
                    (archived . t)))))
              ((symbol-function 'agent-log-codex--maybe-start-catalog-repair)
               #'ignore))
      (should (equal (mapcar (lambda (thread) (alist-get 'id thread))
                             (agent-log-codex--thread-list backend))
                     '("cli-thread" "vscode-thread"
                       "future-thread" "archived-thread"))))))

(ert-deftest agent-log-test-codex-effective-home/uses-active-agent-account ()
  "Catalog discovery follows the account used by new native Codex sessions."
  (let ((backend
         (agent-log--make-codex
          :name "Codex" :key 'codex :directory "/fallback/.codex")))
    (cl-letf (((symbol-function 'agent-codex--effective-codex-home)
               (lambda () "/tmp/.codex-active")))
      (should
       (equal (agent-log-codex--effective-home backend)
              "/tmp/.codex-active/")))))

(ert-deftest agent-log-test-codex-file-lookup/uses-effective-home ()
  "Codex source lookup follows the same account root as native discovery."
  (agent-log-test--with-temp-dir
    (let* ((backend
            (agent-log--make-codex
             :name "Codex" :key 'codex
             :directory (expand-file-name "inactive" agent-log-test--dir)))
           (active-home (expand-file-name "active" agent-log-test--dir))
           (session-id "019df82b-8607-7231-a491-e57316e4fa02")
           (file
            (agent-log-test--write-file
             (concat "active/sessions/2026/05/06/rollout-" session-id
                     ".jsonl")
             "{}\n")))
      (cl-letf (((symbol-function 'agent-log-codex--effective-home)
                 (lambda (_backend) (file-name-as-directory active-home))))
        (should (equal (agent-log--find-session-file backend session-id)
                       file))
        (should
         (equal (gethash session-id
                         (agent-log--build-session-file-index backend))
                file))))))

(ert-deftest agent-log-test-backend-for-file/uses-backend-source-roots ()
  "Backend inference honors account-aware source directories."
  (let* ((fallback
          (agent-log--make-claude
           :name "Claude" :key 'claude-code :directory "/fallback/.claude"))
         (backend
          (agent-log--make-codex
           :name "Codex" :key 'codex :directory "/inactive/.codex"))
         (source "/active/.codex/sessions/2026/05/06/rollout-id.jsonl"))
    (cl-letf (((symbol-function 'agent-log--active-backend-instances)
               (lambda () (list fallback backend)))
              ((symbol-function 'agent-log--backend-source-directories)
               (lambda (actual-backend)
                 (if (eq actual-backend backend)
                     '("/active/.codex/sessions")
                   '("/fallback/.claude")))))
      (should (eq (agent-log--backend-for-file source) backend)))))

(ert-deftest agent-log-test-codex-resume-session/app-server ()
  "Resumes Codex logs through app-server when app-server is the active backend."
  (let ((codex-terminal-backend 'app-server)
        (agent-log--session-project "/tmp/project/")
        (agent-log-codex--exact-resume-paths
         (make-hash-table :test #'equal))
        cached
        called)
    (cl-letf (((symbol-function 'agent-log--read-sessions)
               (lambda (_backend)
                 '(("sid-123" :project "/tmp/project"
                    :file "/tmp/exact-rollout.jsonl"))))
              ((symbol-function 'require)
               (lambda (feature &optional _filename _noerror)
                 (eq feature 'codex)))
              ((symbol-function 'codex--app-server-launch-resume-session)
               (lambda (session-id)
                 (setq called session-id)))
              ((symbol-function 'codex--cache-session-transcript)
               (lambda (session-id file)
                 (setq cached (cons session-id file))))
              ((symbol-function 'file-readable-p)
               (lambda (file) (equal file "/tmp/exact-rollout.jsonl")))
              ((symbol-function 'agent-log-codex--rollout-session-meta)
               (lambda (_file) `((id . "sid-123") (cwd . ,temporary-file-directory))))
              ((symbol-function 'codex--start-subcommand)
               (lambda (&rest _)
                 (ert-fail "app-server resume should not use terminal subcommand"))))
      (agent-log--resume-session agent-log-test--codex-backend "sid-123"))
    (should (equal called "sid-123"))
    (should (equal cached
                   '("sid-123" . "/tmp/exact-rollout.jsonl")))))

(ert-deftest agent-log-test-codex-resume-session/relocated-project ()
  "Resume from an old rendered log uses the relocated transcript directory."
  (require 'codex)
  (agent-log-test--with-temp-dir
    (let* ((old (file-name-as-directory
                 (expand-file-name "old" agent-log-test--dir)))
           (new (file-name-as-directory
                 (expand-file-name "new" agent-log-test--dir)))
           (source (agent-log-test--write-file
                    "rollout.jsonl"
                    (concat (json-serialize
                             `((type . "session_meta")
                               (payload . ((id . "moved") (cwd . ,new)))))
                            "\n")))
           (codex-terminal-backend 'app-server)
           (agent-log-codex--exact-resume-paths (make-hash-table :test #'equal))
           launched)
      (make-directory old)
      (make-directory new)
      (cl-letf (((symbol-function 'agent-log--read-sessions)
                 (lambda (_backend)
                   `(("moved" :project ,old :file ,source))))
                ((symbol-function 'codex--cache-session-transcript) #'ignore)
                ((symbol-function 'codex--app-server-launch-resume-session)
                 (lambda (id) (setq launched (list id default-directory)))))
        (with-temp-buffer
          (setq default-directory old)
          (setq-local agent-log--backend agent-log-test--codex-backend)
          (setq-local agent-log--session-project old)
          (insert (format "<!-- session: moved -->\n<!-- source: %s -->\n" source))
          (agent-log-resume-session)
          (should (equal launched (list "moved" new)))
          (should (equal (gethash "moved" agent-log-codex--exact-resume-paths)
                         source)))))))

(ert-deftest agent-log-test-codex-resume-session/rejects-invalid-header ()
  "Invalid canonical transcript metadata never launches in the cached project."
  (require 'codex)
  (agent-log-test--with-temp-dir
    (dolist (payload `(((id . "other") (cwd . ,agent-log-test--dir))
                       ((id . "moved"))
                       ((id . "moved") (cwd . "relative"))
                       ((id . "moved")
                        (cwd . ,(expand-file-name "missing" agent-log-test--dir)))))
      (let* ((source (agent-log-test--write-file
                      "invalid.jsonl"
                      (concat (json-serialize
                               `((type . "session_meta") (payload . ,payload)))
                              "\n")))
             (agent-log--session-project agent-log-test--dir))
        (cl-letf (((symbol-function 'codex--cache-session-transcript)
                   (lambda (&rest _) (ert-fail "Invalid session was cached"))))
          (should-error
           (agent-log-codex--prepare-resume
            agent-log-test--codex-backend "moved"
            `("moved" :project ,agent-log-test--dir :file ,source))
           :type 'user-error))))))

(ert-deftest agent-log-test-codex-exact-resume/uses-catalog-path ()
  "Agent Log app-server resume sends the exact catalog path without rescanning."
  (agent-log-test--with-temp-dir
    (let* ((session-id "sid-123")
           (transcript (agent-log-test--write-file "exact.jsonl" "{}\n"))
           sent
           fallback-called)
      (puthash session-id transcript agent-log-codex--exact-resume-paths)
      (cl-letf (((symbol-function 'codex--app-server-send-resume)
                 (lambda (method thread)
                   (setq sent (list method thread)))))
        (agent-log-codex--exact-resume-advice
         (lambda (_sid) (setq fallback-called t))
         session-id))
      (should-not fallback-called)
      (should
       (equal sent
              (list "thread/resume"
                    `((id . ,session-id) (path . ,transcript)))))
      (should-not (gethash session-id
                           agent-log-codex--exact-resume-paths)))))

(ert-deftest agent-log-test-codex-resume-session/refreshes-missing-session ()
  "A cache miss resumes once after refresh, even if the launcher disappears."
  (require 'codex)
  (agent-log-test--with-temp-dir
    (let* ((home (file-name-as-directory agent-log-test--dir))
           (file (agent-log-test--write-file
                  "exact.jsonl"
                  (concat (json-serialize
                           `((type . "session_meta")
                             (payload . ((id . "older") (cwd . ,home)))))
                          "\n")))
           (agent-log-codex--catalog-repairs (make-hash-table :test #'equal))
           (agent-log-codex--exact-resume-paths (make-hash-table :test #'equal))
           (codex-terminal-backend 'app-server)
           (buffer (generate-new-buffer " *agent-log-resume-test*"))
           process threads launched starts)
      (unwind-protect
          (cl-letf (((symbol-function 'agent-log-codex--effective-home)
                     (lambda (_backend) home))
                    ((symbol-function 'agent-log--read-sessions)
                     (lambda (_backend) '(("newest" :file "unused"))))
                    ((symbol-function 'agent-log-codex--cached-home-threads)
                     (lambda (_home) threads))
                    ((symbol-function 'agent-log-codex--start-catalog-repair)
                     (lambda (actual-home rollout)
                       (cl-incf starts)
                       (setq process (make-pipe-process
                                      :name "agent-log-test-repair" :noquery t))
                       (process-put process 'repair-active t)
                       (process-put process 'repair-home actual-home)
                       (process-put process 'repair-rollout rollout)
                       (puthash actual-home (list :process process)
                                agent-log-codex--catalog-repairs)))
                    ((symbol-function 'codex--cache-session-transcript) #'ignore)
                    ((symbol-function 'codex--app-server-launch-resume-session)
                     (lambda (id) (push (list id default-directory) launched))))
            (setq starts 0)
            (with-current-buffer buffer
              (setq default-directory home)
              (setq-local agent-log--backend agent-log-test--codex-backend)
              (setq-local agent-log--session-project home)
              (insert (format "<!-- session: older -->\n<!-- source: %s -->\n" file))
              (agent-log-resume-session)
              (agent-log-resume-session))
            (should (= starts 1))
            (should-not launched)
            (should (process-get process 'repair-active))
            (should (= 1 (length (process-get process 'pending-resumes))))
            (kill-buffer buffer)
            (setq threads `(((id . "older") (path . ,file) (cwd . ,home))))
            (agent-log-codex--finish-catalog-repair process nil)
            (should (equal launched (list (list "older" home))))
            (should (equal (gethash "older" agent-log-codex--exact-resume-paths)
                           file))
            (agent-log-codex--finish-catalog-repair process nil)
            (should (= (length launched) 1)))
        (when (and process (process-live-p process)) (delete-process process))
        (when (buffer-live-p buffer) (kill-buffer buffer))))))

(ert-deftest agent-log-test-codex-resume-session/refresh-fails-closed ()
  "Missing IDs, failed discovery, and changed accounts never launch."
  (require 'codex)
  (dolist (failure '(absent failed account))
    (let* ((home "/tmp/agent-log-resume-test/")
           (active-home home)
           (agent-log-codex--catalog-repairs (make-hash-table :test #'equal))
           (process (make-pipe-process :name "agent-log-test-repair" :noquery t))
           messages launched)
      (unwind-protect
          (cl-letf (((symbol-function 'agent-log-codex--effective-home)
                     (lambda (_backend) active-home))
                    ((symbol-function 'agent-log--read-sessions) (lambda (_) nil))
                    ((symbol-function 'agent-log-codex--cached-home-threads)
                     (lambda (_) nil))
                    ((symbol-function 'message)
                     (lambda (format-string &rest args)
                       (push (apply #'format format-string args) messages))))
            (process-put process 'repair-active t)
            (process-put process 'repair-home home)
            (puthash home (list :process process) agent-log-codex--catalog-repairs)
            (agent-log-codex--call-with-resume-session
             agent-log-test--codex-backend "missing"
             (lambda (_) (setq launched t)))
            (when (eq failure 'account) (setq active-home "/tmp/other-account/"))
            (agent-log-codex--finish-catalog-repair
             process (and (eq failure 'failed) "timeout"))
            (should-not launched)
            (should-not (process-get process 'pending-resumes))
            (should
             (seq-some
              (lambda (text)
                (string-match-p
                 (pcase failure
                   ('absent "absent from the refreshed")
                   ('failed "availability is unknown")
                   ('account "account changed"))
                 text))
              messages)))
        (agent-log-codex--stop-catalog-process process nil)))))

(ert-deftest agent-log-test-codex-resume-session/cache-published-before-exit ()
  "A published cache cannot bypass an already queued resume."
  (let* ((home "/tmp/agent-log-resume-test/")
         (agent-log-codex--catalog-repairs (make-hash-table :test #'equal))
         (process (make-pipe-process :name "agent-log-test-repair" :noquery t)))
    (unwind-protect
        (cl-letf (((symbol-function 'agent-log-codex--effective-home)
                   (lambda (_) home))
                  ((symbol-function 'agent-log--read-sessions)
                   (lambda (_) (ert-fail "Pending resume must win over cache"))))
          (puthash home (list :process process) agent-log-codex--catalog-repairs)
          (process-put process 'pending-resumes (list (cons "session" #'ignore)))
          (agent-log-codex--call-with-resume-session
           agent-log-test--codex-backend "session"
           (lambda (_) (ert-fail "Must not launch twice"))))
      (agent-log-codex--stop-catalog-process process nil))))

(ert-deftest agent-log-test-codex-resume-session/rejects-noncanonical-id ()
  "Refuses a raw rollout UUID that Codex's thread catalog cannot resume."
  (let ((codex-terminal-backend 'app-server)
        (agent-log--session-project "/tmp/project/")
        launched)
    (cl-letf (((symbol-function 'agent-log--read-sessions)
               (lambda (_backend)
                 '(("canonical" :project "/tmp/project"))))
              ((symbol-function 'require) (lambda (&rest _) t))
              ((symbol-function 'codex--app-server-launch-resume-session)
               (lambda (_session-id) (setq launched t)))
              ((symbol-function 'codex--start-subcommand)
               (lambda (&rest _) (setq launched t))))
      (should-error
       (agent-log-codex--prepare-resume agent-log-test--codex-backend "raw-child")
       :type 'user-error)
      (should-not launched))))

(ert-deftest agent-log-test-codex-browse-open-resume/canonical-id ()
  "Browses, opens, and resumes the exact ID returned by Codex."
  (agent-log-test--with-temp-dir
    (let* ((session-id "019df82b-8607-7231-a491-e57316e4fa02")
           (project-dir (expand-file-name "onboarding" agent-log-test--dir))
           (jsonl-path
            (agent-log-test--write-file
             (concat "sessions/2026/05/06/rollout-2026-05-06T00-00-00-"
                     session-id ".jsonl")
             (concat
              "{\"timestamp\":\"2026-05-06T00:00:00Z\","
              "\"type\":\"session_meta\",\"payload\":{\"id\":\""
              session-id "\",\"cwd\":\"" project-dir
              "\",\"timestamp\":\"2026-05-06T00:00:00Z\","
              "\"source\":\"vscode\"}}\n"
              "{\"timestamp\":\"2026-05-06T00:00:01Z\","
              "\"type\":\"response_item\",\"payload\":{\"type\":\"message\","
              "\"role\":\"user\",\"content\":[{\"type\":\"input_text\","
              "\"text\":\"Actual prompt\"}]}}\n")))
           (backend
            (agent-log--make-codex
             :name "Codex"
             :key 'codex
             :directory agent-log-test--dir
             :rendered-directory (expand-file-name "rendered"
                                                   agent-log-test--dir)))
           (thread
            `((id . ,session-id)
              (path . ,jsonl-path)
              (preview . "Actual prompt")
              (cwd . ,project-dir)
              (createdAt . 1778025600)
              (updatedAt . 1778025700)
              (source . "vscode")))
           (agent-log-rendered-directory
            (expand-file-name "rendered" agent-log-test--dir))
           (agent-log-group-by-project t)
           (agent-log-auto-summarize-sessions nil)
           (codex-terminal-backend 'app-server)
           (original-require (symbol-function 'require))
           opened-buffer
           launched)
      (make-directory project-dir t)
      (unwind-protect
          (cl-letf (((symbol-function 'agent-log--active-backend-instances)
                     (lambda () (list backend)))
                    ((symbol-function 'agent-log-codex--thread-list)
                     (lambda (_backend) (list thread)))
                    ((symbol-function 'agent-log--completing-read)
                     (lambda (_prompt collection)
                       (if (consp (car collection))
                           (caar collection)
                         (car collection))))
                    ((symbol-function 'pop-to-buffer)
                     (lambda (buffer &rest _)
                       (setq opened-buffer buffer)
                       (set-buffer buffer)))
                    ((symbol-function 'require)
                     (lambda (feature &optional _filename _noerror)
                       (if (eq feature 'codex)
                           t
                         (funcall original-require feature nil t))))
                    ((symbol-function 'agent-log--active-session-ids)
                     (lambda (_backend &optional _sessions) nil))
                    ((symbol-function 'codex--app-server-launch-resume-session)
                     (lambda (actual-id) (setq launched actual-id))))
            (agent-log-browse-sessions)
            (should (buffer-live-p opened-buffer))
            (should (equal agent-log--session-id session-id))
            (agent-log-resume-session)
            (should (equal launched session-id)))
        (when (buffer-live-p opened-buffer)
          (kill-buffer opened-buffer))))))

(ert-deftest agent-log-test-codex-find-session-for-project/process-start ()
  "Uses process start time to distinguish top-level sessions in one project."
  (let* ((dir "/tmp/project")
         (sessions
          `(("newer" :project ,dir :timestamp 200000 :source "cli")
            ("older" :project ,dir :timestamp 100000 :source "cli"))))
    (should (equal (car (agent-log-codex--find-session-for-project
                         dir sessions 101000))
                   "older"))))

(ert-deftest agent-log-test-codex-find-session-for-project/process-start-miss ()
  "Returns nil instead of an unrelated stale session when launch times miss."
  (let* ((dir "/tmp/project")
         (sessions `(("old" :project ,dir :timestamp 100000 :source "cli"))))
    (should-not (agent-log-codex--find-session-for-project
                 dir sessions (+ 100000
                                   agent-log-codex--session-start-match-window-ms
                                   1)))))

(ert-deftest agent-log-test-codex-resumed-session-id-from-command ()
  "Extracts an explicit session ID from a Codex resume command."
  (let ((sid "019df82b-8607-7231-a491-e57316e4fa02"))
    (should (equal (agent-log-codex--resumed-session-id-from-command
                    (list "/usr/bin/env" "sh" "-c" "exec \"$@\""
                          ".." "codex" "--no-alt-screen" "resume" sid))
                   sid))))

(ert-deftest agent-log-test-codex-resumed-session-id-from-command/last ()
  "Returns nil for resume commands that do not name a session ID."
  (should-not (agent-log-codex--resumed-session-id-from-command
               '("codex" "--no-alt-screen" "resume" "--last"))))

(ert-deftest agent-log-test-codex-current-buffer-session-file/resume-id ()
  "Uses an explicit resumed session ID before heuristic matching."
  (let ((sid "019df82b-8607-7231-a491-e57316e4fa02")
        (file "/tmp/resumed.jsonl"))
    (with-temp-buffer
      (cl-letf (((symbol-function 'agent-log-codex--buffer-resumed-session-id)
                 (lambda () sid))
                ((symbol-function 'agent-log--find-session-file)
                 (lambda (_backend session-id)
                   (and (equal session-id sid) file)))
                ((symbol-function 'codex--buffer-directory-for)
                 (lambda (_buffer)
                   (error "heuristic lookup should not run"))))
        (should (equal (agent-log--current-buffer-session-file
                        agent-log-test--codex-backend)
                       file))))))

(ert-deftest agent-log-test-codex-current-buffer-session-file/catalog-is-lazy ()
  "A buffer that names its own session never reads the Codex catalog.
Reading the catalog starts an app-server process, so it must not run
when the buffer already knows which session it holds."
  (let ((sid "019df82b-8607-7231-a491-e57316e4fa02")
        (file "/tmp/resumed.jsonl"))
    (with-temp-buffer
      (cl-letf (((symbol-function 'agent-log-codex--buffer-resumed-session-id)
                 (lambda () sid))
                ((symbol-function 'agent-log--find-session-file)
                 (lambda (_backend session-id)
                   (and (equal session-id sid) file)))
                ((symbol-function 'agent-log--read-sessions)
                 (lambda (&rest _)
                   (ert-fail "catalog must not be read")))
                ((symbol-function 'codex--buffer-directory-for)
                 (lambda (_buffer)
                   (ert-fail "heuristic lookup should not run"))))
        (should (equal (agent-log--current-buffer-session-file
                        agent-log-test--codex-backend)
                       file))))))

(ert-deftest agent-log-test-codex-current-buffer-session-file/recorded-id ()
  "Uses the buffer-local Codex session ID before heuristic matching."
  (let ((sid "019df82b-8607-7231-a491-e57316e4fa02")
        (file "/tmp/recorded.jsonl"))
    (with-temp-buffer
      (setq-local agent-log-codex--buffer-session-id sid)
      (cl-letf (((symbol-function 'agent-log--find-session-file)
                 (lambda (_backend session-id)
                   (and (equal session-id sid) file)))
                ((symbol-function 'agent-log-codex--buffer-resumed-session-id)
                 (lambda ()
                   (ert-fail "resume lookup should not run"))))
        (should (equal (agent-log-codex--buffer-session-file
                        agent-log-test--codex-backend nil)
                       file))))))

(ert-deftest agent-log-test-codex-current-buffer-session-file/visible-text ()
  "Matches the visible terminal transcript to the owning JSONL file."
  (let ((dir "/tmp/project")
        (line "Main project-note scan is clean for legacy Open action items from meetings")
        (file-a (make-temp-file "agent-log-codex-a" nil ".jsonl"))
        (file-b (make-temp-file "agent-log-codex-b" nil ".jsonl")))
    (unwind-protect
        (let ((sessions `(("b" :project ,dir :timestamp 200 :source "cli"
                           :file ,file-b)
                          ("a" :project ,dir :timestamp 100 :source "cli"
                           :file ,file-a))))
          (with-temp-file file-a
            (insert "{\"type\":\"response_item\",\"payload\":{\"content\":\"other\"}}\n"))
          (with-temp-file file-b
            (insert "{\"type\":\"response_item\",\"payload\":{\"content\":\""
                    line "\"}}\n"))
          (with-temp-buffer
            (insert "  - " line "\n\n› Explain this codebase\n")
            (cl-letf (((symbol-function 'agent-log-codex--buffer-resumed-session-id)
                       (lambda () nil))
                      ((symbol-function 'agent-log-codex--buffer-process-start-ms)
                       (lambda () nil))
                      ((symbol-function 'codex--buffer-directory-for)
                       (lambda (_buffer) dir)))
              (should (equal (agent-log-codex--buffer-session-file
                              agent-log-test--codex-backend sessions)
                             file-b)))))
      (delete-file file-a)
      (delete-file file-b))))

(ert-deftest agent-log-test-codex-visible-text/normalizes-display-markup ()
  "Matches terminal snippets despite list markers and Markdown markup."
  (let ((file (make-temp-file "agent-log-codex-markup" nil ".jsonl")))
    (unwind-protect
        (progn
          (with-temp-file file
            (insert "{\"type\":\"response_item\",\"payload\":{\"content\":\""
                    "- Main project-note scan is clean for legacy "
                    "`Open action items from meetings`, routine `Meeting references`, "
                    "inline `DONE`, and checkbox task lists.\"}}\n"))
          (should
           (agent-log-codex--file-contains-p
            file
            (agent-log-codex--normalize-visible-snippet
             "  - Main project-note scan is clean for legacy Open action items from meetings,"))))
      (delete-file file))))

(ert-deftest agent-log-test-codex-session-event-handler ()
  "Records Codex session IDs reported by hook messages."
  (let ((sid "019df82b-8607-7231-a491-e57316e4fa02")
        (file "/tmp/session.jsonl"))
    (with-temp-buffer
      (rename-buffer " *agent-log-codex-event-test*" t)
      (cl-letf (((symbol-function 'agent-log--find-session-file)
                 (lambda (_backend session-id)
                   (and (equal session-id sid) file))))
        (should-not
         (agent-log-codex--session-event-handler
          (list :type "SessionStart"
                :buffer-name (buffer-name)
                :json-data (format "{\"session_id\":\"%s\"}" sid))))
        (should (equal agent-log-codex--buffer-session-id sid))
        (should (equal agent-log-codex--buffer-session-file file))))))

(ert-deftest agent-log-test-codex-active-session-ids ()
  "Returns session IDs for live Codex terminal buffers."
  (let ((buf1 (generate-new-buffer "codex-1"))
        (buf2 (generate-new-buffer "codex-2")))
    (unwind-protect
        (cl-letf (((symbol-function 'require)
                   (lambda (feature &rest _)
                     (eq feature 'codex)))
                  ((symbol-function 'buffer-list)
                   (lambda () (list buf1 buf2)))
                  ((symbol-function 'codex--buffer-p)
                   (lambda (buffer) (memq buffer (list buf1 buf2))))
                  ((symbol-function 'get-buffer-process)
                   (lambda (buffer) (and (eq buffer buf1) 'process)))
                  ((symbol-function 'process-live-p)
                   (lambda (_process) t))
                  ((symbol-function 'agent-log--read-sessions)
                   (lambda (_backend) 'sessions))
                  ((symbol-function 'agent-log-codex--buffer-session-file)
                   (lambda (_backend sessions)
                     (and (eq sessions 'sessions)
                          (eq (current-buffer) buf1)
                          "/tmp/rollout-2026-05-06T00-00-00-019df82b-8607-7231-a491-e57316e4fa02.jsonl"))))
          (should (equal (agent-log--active-session-ids
                          agent-log-test--codex-backend)
                         '("019df82b-8607-7231-a491-e57316e4fa02"))))
      (kill-buffer buf1)
      (kill-buffer buf2))))

(ert-deftest agent-log-test-claude-active-session-ids/standalone-nil ()
  "Reports no live Claude ids without the agent integration."
  (cl-letf (((symbol-function 'agent-backend) (lambda (_key) nil)))
    (should-not (agent-log--active-session-ids
                 agent-log-test--claude-backend))))

;;;;;; Entry normalization

(ert-deftest agent-log-test-codex-normalize/session-meta ()
  "Normalizes session_meta to a progress entry."
  (let* ((raw (list :type "session_meta"
                    :timestamp "2026-04-01T18:00:00Z"
                    :payload (list :id "abc" :cwd "/tmp/project"
                                   :timestamp "2026-04-01T18:00:00Z")))
         (result (agent-log--normalize-entries agent-log-test--codex-backend
                                               (list raw))))
    (should (= (length result) 1))
    (should (equal (plist-get (car result) :type) "progress"))
    (should (equal (plist-get (car result) :cwd) "/tmp/project"))))

(ert-deftest agent-log-test-codex-render/session-meta-only-has-date ()
  "Renders a session_meta-only Codex file with a real session date."
  (agent-log-test--with-temp-dir
    (let* ((jsonl-content
            (concat
             "{\"type\":\"session_meta\","
             "\"timestamp\":\"2026-04-01T18:00:00Z\","
             "\"payload\":{\"id\":\"abc\","
             "\"cwd\":\"/tmp/project\","
             "\"timestamp\":\"2026-04-01T18:00:00Z\"}}\n"))
           (jsonl-path (agent-log-test--write-file "codex.jsonl" jsonl-content))
           (output-path (expand-file-name "output.md" agent-log-test--dir))
           (metadata (list :file jsonl-path
                           :timestamp 1775066400000
                           :project "/tmp/project"
                           :display ""
                           :rendered-file output-path
                           :backend agent-log-test--codex-backend)))
      (agent-log--render-to-file "abc" metadata)
      (let ((content (with-temp-buffer
                       (insert-file-contents output-path)
                       (buffer-string))))
        (should (string-match-p "# Session: project" content))
        (should (string-match-p "2026-04-01" content))
        (should-not (string-match-p "unknown" content))))))

(ert-deftest agent-log-test-codex-normalize/user-message ()
  "Normalizes a user message response_item."
  (let* ((raw (list :type "response_item"
                    :timestamp "2026-04-01T18:00:00Z"
                    :payload (list :type "message" :role "user"
                                   :content (list (list :type "input_text"
                                                        :text "Fix the bug")))))
         (result (agent-log--normalize-entries agent-log-test--codex-backend
                                               (list raw))))
    (should (= (length result) 1))
    (let ((entry (car result)))
      (should (equal (plist-get entry :type) "user"))
      (should (equal (plist-get (plist-get entry :message) :role) "user"))
      (let ((content (plist-get (plist-get entry :message) :content)))
        (should (equal (plist-get (car content) :type) "text"))
        (should (equal (plist-get (car content) :text) "Fix the bug"))))))

(ert-deftest agent-log-test-codex-normalize/assistant-message ()
  "Normalizes an assistant message response_item."
  (let* ((raw (list :type "response_item"
                    :timestamp "2026-04-01T18:00:00Z"
                    :payload (list :type "message" :role "assistant"
                                   :content (list (list :type "output_text"
                                                        :text "I'll fix it"))
                                   :phase "commentary")))
         (result (agent-log--normalize-entries agent-log-test--codex-backend
                                               (list raw))))
    (should (= (length result) 1))
    (let ((entry (car result)))
      (should (equal (plist-get entry :type) "assistant"))
      (let ((content (plist-get (plist-get entry :message) :content)))
        (should (equal (plist-get (car content) :text) "I'll fix it"))))))

(ert-deftest agent-log-test-codex-conversation-text-from-file/spaced-json ()
  "Extracts Codex conversation text from JSON with spaces."
  (agent-log-test--with-temp-dir
    (let* ((jsonl-content
            (concat
             "{\"type\": \"response_item\", "
             "\"timestamp\": \"2026-04-01T18:00:00Z\", "
             "\"payload\": {\"type\": \"message\", \"role\": \"user\", "
             "\"content\": [{\"type\": \"input_text\", "
             "\"text\": \"Fix the bug\"}]}}\n"))
           (jsonl-path (agent-log-test--write-file "codex.jsonl" jsonl-content)))
      (should (equal (agent-log--conversation-text-from-file
                      jsonl-path agent-log-test--codex-backend)
                     "User: Fix the bug\n\n")))))

(ert-deftest agent-log-test-codex-conversation-text-from-file/skips-agents ()
  "Skips injected AGENTS instructions in Codex summary text."
  (agent-log-test--with-temp-dir
    (let* ((jsonl-content
            (concat
             "{\"type\":\"response_item\",\"payload\":{\"type\":\"message\","
             "\"role\":\"user\",\"content\":[{\"type\":\"input_text\","
             "\"text\":\"# AGENTS.md instructions for /tmp\\nignore\"}]}}\n"
             "{\"type\":\"response_item\",\"payload\":{\"type\":\"message\","
             "\"role\":\"user\",\"content\":[{\"type\":\"input_text\","
             "\"text\":\"Fix the bug\"}]}}\n"))
           (jsonl-path (agent-log-test--write-file "codex.jsonl" jsonl-content)))
      (should (equal (agent-log--conversation-text-from-file
                      jsonl-path agent-log-test--codex-backend)
                     "User: Fix the bug\n\n")))))

(ert-deftest agent-log-test-conversation-text-from-file/stops-at-limit ()
  "Stops parsing summary lines once enough text has been collected."
  (agent-log-test--with-temp-dir
    (let* ((agent-log-summary-max-content-length 30)
           (jsonl-content
            (concat
             "{\"type\":\"user\",\"message\":{\"role\":\"user\","
             "\"content\":\"This message is already long enough\"}}\n"
             "{\"type\":\"user\",\"message\":{\"role\":\"user\","
             "\"content\":\"This line should not be parsed\"}}\n"))
           (path (agent-log-test--write-file "s1.jsonl" jsonl-content))
           (calls 0))
      (cl-letf* ((parse (symbol-function 'agent-transcript-parse-line))
                 ((symbol-function 'agent-transcript-parse-line)
                  (lambda (line) (cl-incf calls) (funcall parse line))))
        (agent-log--conversation-text-from-file
         path agent-log-test--claude-backend)
        (should (= calls 1))))))

(ert-deftest agent-log-test-codex-normalize/developer-message-skipped ()
  "Skips developer messages during normalization."
  (let* ((raw (list :type "response_item"
                    :timestamp "2026-04-01T18:00:00Z"
                    :payload (list :type "message" :role "developer"
                                   :content (list (list :type "input_text"
                                                        :text "system instructions")))))
         (result (agent-log--normalize-entries agent-log-test--codex-backend
                                               (list raw))))
    (should (null result))))

(ert-deftest agent-log-test-codex-normalize/function-call ()
  "Normalizes a function_call to a tool_use entry."
  (let* ((raw (list :type "response_item"
                    :timestamp "2026-04-01T18:00:00Z"
                    :payload (list :type "function_call"
                                   :name "exec_command"
                                   :arguments "{\"cmd\":\"ls\",\"workdir\":\"/tmp\"}"
                                   :call_id "call_123")))
         (result (agent-log--normalize-entries agent-log-test--codex-backend
                                               (list raw))))
    (should (= (length result) 1))
    (let* ((entry (car result))
           (content (plist-get (plist-get entry :message) :content))
           (tool-use (car content)))
      (should (equal (plist-get entry :type) "assistant"))
      (should (equal (plist-get tool-use :type) "tool_use"))
      (should (equal (plist-get tool-use :name) "exec_command"))
      (should (equal (plist-get (plist-get tool-use :input) :cmd) "ls")))))

(ert-deftest agent-log-test-codex-normalize/function-call-output ()
  "Normalizes a function_call_output to a tool_result entry."
  (let* ((raw (list :type "response_item"
                    :timestamp "2026-04-01T18:00:00Z"
                    :payload (list :type "function_call_output"
                                   :call_id "call_123"
                                   :output "file.txt")))
         (result (agent-log--normalize-entries agent-log-test--codex-backend
                                               (list raw))))
    (should (= (length result) 1))
    (let* ((entry (car result))
           (content (plist-get (plist-get entry :message) :content))
           (tool-result (car content)))
      (should (equal (plist-get entry :type) "user"))
      (should (equal (plist-get tool-result :type) "tool_result"))
      (should (equal (plist-get tool-result :content) "file.txt")))))

(ert-deftest agent-log-test-codex-normalize/event-msg-skipped ()
  "Skips event_msg entries during normalization."
  (let* ((raw (list :type "event_msg"
                    :timestamp "2026-04-01T18:00:00Z"
                    :payload (list :type "task_started")))
         (result (agent-log--normalize-entries agent-log-test--codex-backend
                                               (list raw))))
    (should (null result))))

(ert-deftest agent-log-test-codex-normalize/turn-context-skipped ()
  "Skips turn_context entries during normalization."
  (let* ((raw (list :type "turn_context"
                    :timestamp "2026-04-01T18:00:00Z"
                    :payload (list :turn_id "t1" :cwd "/tmp")))
         (result (agent-log--normalize-entries agent-log-test--codex-backend
                                               (list raw))))
    (should (null result))))

(ert-deftest agent-log-test-codex-normalize/system-xml-filtered ()
  "Filters out system XML text items during normalization."
  (let* ((raw (list :type "response_item"
                    :timestamp "2026-04-01T18:00:00Z"
                    :payload (list :type "message" :role "user"
                                   :content (list (list :type "input_text"
                                                        :text "<environment_context>\n  <cwd>/tmp</cwd>\n</environment_context>")))))
         (result (agent-log--normalize-entries agent-log-test--codex-backend
                                               (list raw))))
    ;; The entry should be skipped entirely since all text was system XML.
    (should (null result))))

(ert-deftest agent-log-test-codex-normalize/mixed-system-and-user-text ()
  "Keeps user text when mixed with system XML in the same message."
  (let* ((raw (list :type "response_item"
                    :timestamp "2026-04-01T18:00:00Z"
                    :payload (list :type "message" :role "user"
                                   :content (list (list :type "input_text"
                                                        :text "<environment_context>\n  <cwd>/tmp</cwd>\n</environment_context>")
                                                  (list :type "input_text"
                                                        :text "Fix the bug")))))
         (result (agent-log--normalize-entries agent-log-test--codex-backend
                                               (list raw))))
    (should (= (length result) 1))
    (let* ((content (plist-get (plist-get (car result) :message) :content)))
      ;; Only the non-system text should remain.
      (should (= (length content) 1))
      (should (equal (plist-get (car content) :text) "Fix the bug")))))

;;;;;; Turn merging

(ert-deftest agent-log-test-codex-normalize/consecutive-assistant-merged ()
  "Merges consecutive assistant entries into a single turn."
  (let* ((entries (list (list :type "response_item"
                              :timestamp "2026-04-01T18:00:00Z"
                              :payload (list :type "message" :role "assistant"
                                             :content (list (list :type "output_text"
                                                                  :text "Checking..."))))
                        (list :type "response_item"
                              :timestamp "2026-04-01T18:00:01Z"
                              :payload (list :type "function_call"
                                             :name "exec_command"
                                             :arguments "{\"cmd\":\"ls\"}"
                                             :call_id "call_1"))))
         (result (agent-log--normalize-entries agent-log-test--codex-backend entries)))
    ;; Should merge into a single assistant turn.
    (should (= (length result) 1))
    (let* ((entry (car result))
           (content (plist-get (plist-get entry :message) :content)))
      (should (equal (plist-get entry :type) "assistant"))
      ;; Should have both the text and the tool_use.
      (should (= (length content) 2))
      (should (equal (plist-get (car content) :type) "text"))
      (should (equal (plist-get (cadr content) :type) "tool_use")))))

(ert-deftest agent-log-test-codex-normalize/user-assistant-not-merged ()
  "Does not merge user and assistant entries."
  (let* ((entries (list (list :type "response_item"
                              :timestamp "2026-04-01T18:00:00Z"
                              :payload (list :type "message" :role "user"
                                             :content (list (list :type "input_text"
                                                                  :text "Hello"))))
                        (list :type "response_item"
                              :timestamp "2026-04-01T18:00:01Z"
                              :payload (list :type "message" :role "assistant"
                                             :content (list (list :type "output_text"
                                                                  :text "Hi"))))))
         (result (agent-log--normalize-entries agent-log-test--codex-backend entries)))
    (should (= (length result) 2))
    (should (equal (plist-get (car result) :type) "user"))
    (should (equal (plist-get (cadr result) :type) "assistant"))))

;;;;;; Conversation filtering

(ert-deftest agent-log-test-codex-conversation-entry-p/user ()
  "Recognizes user entries."
  (let ((entry (list :type "user" :message (list :content "hello"))))
    (should (agent-log--conversation-entry-p agent-log-test--codex-backend entry))))

(ert-deftest agent-log-test-codex-conversation-entry-p/assistant ()
  "Recognizes assistant entries."
  (let ((entry (list :type "assistant" :message (list :content "hi"))))
    (should (agent-log--conversation-entry-p agent-log-test--codex-backend entry))))

(ert-deftest agent-log-test-codex-conversation-entry-p/progress-excluded ()
  "Excludes progress entries."
  (let ((entry (list :type "progress")))
    (should-not (agent-log--conversation-entry-p agent-log-test--codex-backend entry))))

(ert-deftest agent-log-test-codex-system-entry-p/environment-context ()
  "Detects <environment_context> system tag."
  (let ((entry (list :message (list :content "<environment_context><cwd>/tmp</cwd></environment_context>"))))
    (should (agent-log--system-entry-p agent-log-test--codex-backend entry))))

(ert-deftest agent-log-test-codex-system-entry-p/turn-aborted ()
  "Detects <turn_aborted> system tag."
  (let ((entry (list :message (list :content "<turn_aborted>interrupted</turn_aborted>"))))
    (should (agent-log--system-entry-p agent-log-test--codex-backend entry))))

(ert-deftest agent-log-test-codex-system-entry-p/recommended-plugins ()
  "Detects the injected <recommended_plugins> block."
  (let ((entry
         (list :message
               (list :content
                     "<recommended_plugins>Here is a list...</recommended_plugins>"))))
    (should (agent-log--system-entry-p agent-log-test--codex-backend entry))))

(ert-deftest agent-log-test-codex-system-entry-p/normal-message ()
  "Does not flag normal user messages as system."
  (let ((entry (list :message (list :content "Fix the bug"))))
    (should-not (agent-log--system-entry-p agent-log-test--codex-backend entry))))

(ert-deftest agent-log-test-codex-system-entry-p/list-content-all-system ()
  "Detects system entries with list content where all items are system XML."
  (let ((entry (list :message
                     (list :content
                           (list (list :type "text"
                                       :text "<environment_context><cwd>/tmp</cwd></environment_context>")
                                 (list :type "text"
                                       :text "<permissions instructions>...</permissions>"))))))
    (should (agent-log--system-entry-p agent-log-test--codex-backend entry))))

(ert-deftest agent-log-test-codex-system-entry-p/list-content-mixed ()
  "Non-system entry when list content has a non-system text item."
  (let ((entry (list :message
                     (list :content
                           (list (list :type "text"
                                       :text "<environment_context><cwd>/tmp</cwd></environment_context>")
                                 (list :type "text"
                                       :text "Fix the bug"))))))
    (should-not (agent-log--system-entry-p agent-log-test--codex-backend entry))))

;;;;;; First user text

(ert-deftest agent-log-test-codex-first-user-text/basic ()
  "Extracts first genuine user text after normalization."
  (let* ((entries (list (list :type "user"
                              :message (list :content
                                             (list (list :type "text"
                                                         :text "Fix the bug")))))))
    (should (equal (agent-log--first-user-text agent-log-test--codex-backend entries)
                   "Fix the bug"))))

(ert-deftest agent-log-test-codex-first-user-text/skips-system ()
  "Skips system user entries to find first genuine text."
  (let* ((entries (list (list :type "user"
                              :message (list :content "<environment_context>...</environment_context>"))
                        (list :type "user"
                              :message (list :content
                                             (list (list :type "text"
                                                         :text "Real question")))))))
    (should (equal (agent-log--first-user-text agent-log-test--codex-backend entries)
                   "Real question"))))

(ert-deftest agent-log-test-codex-first-user-text/skips-agents ()
  "Skips injected AGENTS instructions to find first genuine text."
  (let* ((entries (list (list :type "user"
                              :message (list :content "# AGENTS.md instructions for /tmp"))
                        (list :type "user"
                              :message (list :content
                                             (list (list :type "text"
                                                         :text "Real question")))))))
    (should (equal (agent-log--first-user-text agent-log-test--codex-backend entries)
                   "Real question"))))

(ert-deftest agent-log-test-codex-first-user-text/skips-recommended-plugins ()
  "Does not use injected plugin recommendations as a title."
  (let* ((entries
          (list
           (list :type "user"
                 :message
                 (list :content
                       "<recommended_plugins>Here is a list...</recommended_plugins>"))
           (list :type "user"
                 :message (list :content "The actual user prompt")))))
    (should
     (equal (agent-log--first-user-text agent-log-test--codex-backend entries)
            "The actual user prompt"))))

;;;;;; Tool input summaries

(ert-deftest agent-log-test-codex-summarize-tool/exec-command ()
  "Summarizes exec_command tool input."
  (let ((result (agent-log--summarize-tool-input-by-name
                 agent-log-test--codex-backend
                 "exec_command"
                 (list :cmd "ls -la" :workdir "/tmp"))))
    (should (string-match-p "ls -la" result))
    (should (string-match-p "/tmp" result))))

(ert-deftest agent-log-test-codex-summarize-tool/exec-command-no-workdir ()
  "Summarizes exec_command without workdir."
  (let ((result (agent-log--summarize-tool-input-by-name
                 agent-log-test--codex-backend
                 "exec_command"
                 (list :cmd "pwd"))))
    (should (string-match-p "pwd" result))
    (should-not (string-match-p "workdir" result))))

(ert-deftest agent-log-test-codex-summarize-tool/unknown-tool-empty ()
  "Returns empty string for unknown tools."
  (let ((result (agent-log--summarize-tool-input-by-name
                 agent-log-test--codex-backend
                 "unknown_tool"
                 (list :foo "bar"))))
    (should (string-empty-p result))))

;;;;;; Message text extraction

(ert-deftest agent-log-test-codex-extract-message-text/string ()
  "Extracts text from string content."
  (should (equal (agent-log--extract-message-text
                  agent-log-test--codex-backend "hello")
                 "hello")))

(ert-deftest agent-log-test-codex-extract-message-text/list ()
  "Extracts text from list content, ignoring tool_use items."
  (let ((content (list (list :type "text" :text "Fix it")
                       (list :type "tool_use" :name "exec_command"))))
    (should (equal (agent-log--extract-message-text
                    agent-log-test--codex-backend content)
                   "Fix it"))))

;;;;;; Session file index

(ert-deftest agent-log-test-codex-session-id-regexp ()
  "Extracts session UUID from Codex rollout filename."
  (let ((filename "rollout-2026-03-29T08-34-07-019d395f-687b-73c2-a8f5-384bdafbc3e0.jsonl"))
    (should (string-match agent-log-codex--session-id-regexp filename))
    (should (equal (match-string 1 filename)
                   "019d395f-687b-73c2-a8f5-384bdafbc3e0"))))

;;;;;; Content helpers

(ert-deftest agent-log-test-codex-content-non-empty-p/string ()
  "Non-empty string is truthy."
  (should (agent-log-codex--content-non-empty-p "hello")))

(ert-deftest agent-log-test-codex-content-non-empty-p/empty-string ()
  "Empty or blank string is falsy."
  (should-not (agent-log-codex--content-non-empty-p ""))
  (should-not (agent-log-codex--content-non-empty-p "  ")))

(ert-deftest agent-log-test-codex-content-non-empty-p/list ()
  "Non-empty list is truthy, empty list is falsy."
  (should (agent-log-codex--content-non-empty-p '((:type "text" :text "hi"))))
  (should-not (agent-log-codex--content-non-empty-p nil)))

(ert-deftest agent-log-test-codex-parse-arguments/valid ()
  "Parses valid JSON arguments string."
  (let ((result (agent-log-codex--parse-arguments "{\"cmd\":\"ls\"}")))
    (should (equal (plist-get result :cmd) "ls"))))

(ert-deftest agent-log-test-codex-parse-arguments/invalid ()
  "Returns nil for invalid JSON."
  (should (null (agent-log-codex--parse-arguments "not json"))))

(ert-deftest agent-log-test-codex-parse-arguments/nil ()
  "Returns nil for nil input."
  (should (null (agent-log-codex--parse-arguments nil))))

;;;;;; Web search and custom tool normalization

(ert-deftest agent-log-test-codex-normalize/web-search ()
  "Normalizes web_search_call to a tool_use entry."
  (let* ((raw (list :type "response_item"
                    :timestamp "2026-04-01T18:00:00Z"
                    :payload (list :type "web_search_call"
                                   :status "completed"
                                   :action (list :type "search"
                                                 :query "emacs codex integration"))))
         (result (agent-log--normalize-entries agent-log-test--codex-backend
                                               (list raw))))
    (should (= (length result) 1))
    (let* ((entry (car result))
           (content (plist-get (plist-get entry :message) :content))
           (tool-use (car content)))
      (should (equal (plist-get tool-use :name) "WebSearch"))
      (should (equal (plist-get (plist-get tool-use :input) :query)
                     "emacs codex integration")))))

(ert-deftest agent-log-test-codex-normalize/custom-tool-call ()
  "Normalizes custom_tool_call to a tool_use entry."
  (let* ((raw (list :type "response_item"
                    :timestamp "2026-04-01T18:00:00Z"
                    :payload (list :type "custom_tool_call"
                                   :name "apply_patch"
                                   :input "*** Begin Patch\n*** Add File: /tmp/test.txt"
                                   :call_id "call_456")))
         (result (agent-log--normalize-entries agent-log-test--codex-backend
                                               (list raw))))
    (should (= (length result) 1))
    (let* ((entry (car result))
           (content (plist-get (plist-get entry :message) :content))
           (tool-use (car content)))
      (should (equal (plist-get tool-use :name) "apply_patch")))))

;;;;; Redaction

;; Startup

(ert-deftest agent-log-test-startup/installs-session-end-handlers ()
  "Loading `agent-log' with the automatic options on installs every handler.
The handlers once waited for their libraries to load, which left the
automatic actions, and the redaction of renders, off in a fresh Emacs
until something else loaded them.  A fresh process shows that."
  (let* ((form
          '(progn
             (customize-set-variable 'agent-log-auto-sync-sessions t)
             (customize-set-variable 'agent-log-auto-redact-sessions t)
             (require 'agent-log)
             (prin1 (list (and (memq 'agent-log-claude--session-end-handler
                                     claude-code-event-hook)
                               t)
                          (and (memq 'agent-log-redact--session-end-handler
                                     claude-code-event-hook)
                               t)
                          (and (advice-member-p 'agent-log-redact--filter-return
                                                'agent-log--render-entry)
                               t)))))
         (output
          (with-temp-buffer
            (let ((process-environment
                   (cons (concat "EMACSLOADPATH="
                                 (mapconcat #'identity load-path
                                            path-separator))
                         process-environment)))
              (call-process (expand-file-name invocation-name
                                              invocation-directory)
                            nil t nil "-Q" "--batch" "--eval"
                            (prin1-to-string form)))
            (buffer-string))))
    (should (string-suffix-p "(t t t)" (string-trim output)))))

(ert-deftest agent-log-test-startup/redact-loads-alone ()
  "`agent-log-redact' loads without `agent-log', and redacts.
`agent-remote' loads it alone to redact the phone's transcripts; it once
failed there because it read `agent-log-auto-redact-sessions', which only
`agent-log' defines.  A fresh process shows that."
  (let* ((form
          '(progn
             (require 'agent-log-redact)
             (prin1 (list (featurep 'agent-log)
                          (and (memq 'agent-log-redact--session-end-handler
                                     (bound-and-true-p claude-code-event-hook))
                               t)
                          (string-search
                           "ghp_" (agent-log-redact-text
                                   (concat "x ghp_" (make-string 40 ?a))))))))
         (output
          (with-temp-buffer
            (let ((process-environment
                   (cons (concat "EMACSLOADPATH="
                                 (mapconcat #'identity load-path
                                            path-separator))
                         process-environment)))
              (call-process (expand-file-name invocation-name
                                              invocation-directory)
                            nil t nil "-Q" "--batch" "--eval"
                            (prin1-to-string form)))
            (buffer-string))))
    (should (string-suffix-p "(nil nil nil)" (string-trim output)))))

(ert-deftest agent-log-test-redact-session-end-handler/passes-stop-on ()
  "A stop event still reaches the `claude-code-event-hook' functions after it.
The hook runs until a function returns non-nil, so a scheduled scrub must
not stop agent.el from seeing that the turn ended."
  (let ((agent-log-auto-redact-sessions t)
        (claude-code-event-hook nil)
        seen)
    (cl-letf (((symbol-function 'run-with-timer) (lambda (&rest _) 'timer)))
      (add-hook 'claude-code-event-hook
                (lambda (message) (setq seen (plist-get message :type)) nil))
      (add-hook 'claude-code-event-hook #'agent-log-redact--session-end-handler)
      (should-not (run-hook-with-args-until-success
                   'claude-code-event-hook '(:type stop)))
      (should (eq seen 'stop)))))

(ert-deftest agent-log-test-redact-rebuild-all/uses-canonical-sessions ()
  "Rebuilds only sessions in each provider's canonical catalog."
  (let (cleared sync-args)
    (cl-letf (((symbol-function 'yes-or-no-p) (lambda (&rest _) t))
              ((symbol-function 'agent-log-redact--clear-rendered-directory)
               (lambda () (setq cleared t)))
              ((symbol-function 'agent-log-sync-sessions)
               (lambda (&rest args) (setq sync-args args))))
      (agent-log-redact-rebuild-all)
      (should cleared)
      (should (functionp (car sync-args)))
      (should-not (cadr sync-args)))))

(ert-deftest agent-log-test-redact-text/long-unterminated-private-key ()
  "Scan a long private-key header with no footer without regexp overflow.
The body pattern once used an alternation group, which pushes a backtrack
point per character and overflowed the matcher on long JSONL lines."
  (let* ((marker (concat "PRIV" "ATE KEY-----"))
         (text (concat "-----BEG" "IN RSA " marker
                       (make-string 2000000 ?a))))
    (should (equal (agent-log-redact-text text) text))))

;; `json-serialize' returns UTF-8 bytes; a redacted line must come back as
;; the characters the buffer holds.
(ert-deftest agent-log-test-redact-scrub-jsonl-line/returns-characters ()
  "A redacted line is a multibyte string that keeps text outside ASCII."
  (let* ((agent-log-redact-extra-patterns '(("SECRET-[0-9]+" . "test-secret")))
         (new (agent-log-redact--scrub-jsonl-line
               "{\"text\":\"‘x’ café SECRET-123\"}")))
    (should (multibyte-string-p new))
    (should (string-prefix-p "‘x’ café "
                             (gethash "text" (json-parse-string new))))
    (should-not (string-search "SECRET-123" new))))

(ert-deftest agent-log-test-redact-scrub-jsonl-file/writes-utf-8-bytes ()
  "A redacted file is valid UTF-8 that keeps text outside ASCII."
  (let ((agent-log-redact-extra-patterns '(("SECRET-[0-9]+" . "test-secret")))
        (file (make-temp-file "agent-log-redact-" nil ".jsonl")))
    (unwind-protect
        (progn
          (let ((coding-system-for-write 'utf-8-unix))
            (write-region "{\"text\":\"‘x’ café SECRET-123\"}\n{\"t\":\"né\"}\n"
                          nil file nil 'silent))
          (should (agent-log-redact--scrub-jsonl-file file))
          (with-temp-buffer
            (let ((coding-system-for-read 'utf-8))
              (insert-file-contents file))
            (should (string-prefix-p "‘x’ café "
                                     (gethash "text" (json-parse-buffer))))
            (should (equal (gethash "t" (json-parse-buffer)) "né"))))
      (delete-file file))))

(ert-deftest agent-log-test-redact-scrub-jsonl-file/leaves-open-file-alone ()
  "A file a running program has open is neither rewritten nor replaced."
  (let* ((agent-log-redact-extra-patterns '(("SECRET-[0-9]+" . "test-secret")))
         (file (make-temp-file "agent-log-redact-" nil ".jsonl"))
         (text "{\"text\":\"SECRET-123\"}\n")
         (holder nil))
    (unwind-protect
        (progn
          (write-region text nil file nil 'silent)
          (setq holder (start-process "agent-log-test-holder" nil
                                      "tail" "-f" file))
          (with-timeout (5 (error "The holder never opened the file"))
            (while (not (agent-log-redact--file-open-p file))
              (sleep-for 0.05)))
          (let ((inode (file-attribute-inode-number (file-attributes file))))
            (should (eq (agent-log-redact--scrub-jsonl-file file) 'in-use))
            (should (eq (agent-log-redact--try-scrub-jsonl-file file) 'in-use))
            (should (equal (file-attribute-inode-number (file-attributes file))
                           inode)))
          (should (equal (with-temp-buffer (insert-file-contents file)
                                           (buffer-string))
                         text))
          (delete-process holder)
          (with-timeout (5 (error "The holder never let go of the file"))
            (while (agent-log-redact--file-open-p file)
              (sleep-for 0.05)))
          (should (eq (agent-log-redact--try-scrub-jsonl-file file) 'changed)))
      (when (process-live-p holder) (delete-process holder))
      (delete-file file))))

(ert-deftest agent-log-test-redact-scrub-jsonl/continues-past-failed-file ()
  "Scrub the files after one that errors and return the failed one."
  (let* ((root (make-temp-file "agent-log-redact-" t))
         (bad (expand-file-name "a.jsonl" root))
         (good (expand-file-name "b.jsonl" root))
         (secret (concat "sk-" (make-string 24 ?a)))
         (agent-log-redact-jsonl-roots (list root))
         (agent-log-redact-active-session-seconds 0)
         (agent-log-redact-scrub-state-file
          (expand-file-name "state.eld" root))
         (inhibit-message t))
    (unwind-protect
        (progn
          (with-temp-file bad (insert "{}\n"))
          (with-temp-file good
            (insert (format "{\"text\":\"%s\"}\n" secret)))
          (cl-letf* ((orig (symbol-function
                            'agent-log-redact--scrub-jsonl-file))
                     ((symbol-function 'agent-log-redact--scrub-jsonl-file)
                      (lambda (file)
                        (if (equal file bad)
                            (error "Boom")
                          (funcall orig file)))))
            (should (equal (agent-log-redact-scrub-jsonl) (list bad))))
          (should-not (string-match-p
                       (regexp-quote secret)
                       (with-temp-buffer
                         (insert-file-contents good)
                         (buffer-string)))))
      (delete-directory root t))))

(defmacro agent-log-test--with-scrub-root (&rest body)
  "Run BODY with the scrubber pointed at a fresh temporary root.
BODY can refer to `root' and `scanned', the list of files the scrubber
tried, most recent first."
  (declare (indent 0))
  `(let* ((root (make-temp-file "agent-log-redact-" t))
          (agent-log-redact-jsonl-roots (list root))
          (agent-log-redact-active-session-seconds 0)
          (agent-log-redact-scrub-state-file
           (expand-file-name "state.eld" root))
          (inhibit-message t)
          (scanned nil))
     (unwind-protect
         (cl-letf* ((orig (symbol-function 'agent-log-redact--scrub-jsonl-file))
                    ((symbol-function 'agent-log-redact--scrub-jsonl-file)
                     (lambda (file)
                       (push file scanned)
                       (funcall orig file))))
           ,@body)
       (delete-directory root t))))

(defun agent-log-test--write-jsonl (file age)
  "Create FILE with one JSONL line, last modified AGE seconds ago."
  (with-temp-file file (insert "{}\n"))
  (set-file-times file (time-subtract nil age)))

(ert-deftest agent-log-test-redact-scrub-jsonl/scans-only-changed-files ()
  "Skip files last modified before the previous run's cutoff."
  (agent-log-test--with-scrub-root
    (let ((old (expand-file-name "old.jsonl" root))
          (new (expand-file-name "new.jsonl" root)))
      (agent-log-test--write-jsonl old 100)
      (agent-log-redact-scrub-jsonl)
      (should (equal scanned (list old)))
      (setq scanned nil)
      (agent-log-test--write-jsonl new 0)
      (agent-log-redact-scrub-jsonl)
      (should (equal scanned (list new))))))

(ert-deftest agent-log-test-redact-scrub-jsonl/rescans-after-settings-change ()
  "Scan every file again when the redaction patterns change."
  (agent-log-test--with-scrub-root
    (let ((old (expand-file-name "old.jsonl" root)))
      (agent-log-test--write-jsonl old 100)
      (agent-log-redact-scrub-jsonl)
      (setq scanned nil)
      (let ((agent-log-redact-extra-patterns '(("zzz" . "test"))))
        (agent-log-redact-scrub-jsonl))
      (should (equal scanned (list old))))))

(ert-deftest agent-log-test-redact-scrub-jsonl/full-scans-everything ()
  "Scan every file when FULL is non-nil."
  (agent-log-test--with-scrub-root
    (let ((old (expand-file-name "old.jsonl" root)))
      (agent-log-test--write-jsonl old 100)
      (agent-log-redact-scrub-jsonl)
      (setq scanned nil)
      (agent-log-redact-scrub-jsonl t)
      (should (equal scanned (list old))))))

(ert-deftest agent-log-test-redact-scrub-jsonl/retries-failed-files ()
  "Retry a file that failed even when it has not changed since."
  (agent-log-test--with-scrub-root
    (let ((bad (expand-file-name "bad.jsonl" root)))
      (agent-log-test--write-jsonl bad 100)
      (cl-letf (((symbol-function 'agent-log-redact--scrub-jsonl-line)
                 (lambda (_) (error "Boom"))))
        (should (equal (agent-log-redact-scrub-jsonl) (list bad))))
      (setq scanned nil)
      (should-not (agent-log-redact-scrub-jsonl))
      (should (equal scanned (list bad)))
      (setq scanned nil)
      (agent-log-redact-scrub-jsonl)
      (should-not scanned))))

(ert-deftest agent-log-test-redact-request-scrub/runs-one-at-a-time ()
  "Queue a request made during a run and start it when the run ends."
  (let ((spawned 0)
        (agent-log-redact--scrubber-process nil)
        (agent-log-redact--scrubber-rerun nil)
        (live t))
    (cl-letf (((symbol-function 'agent-log-redact--spawn-scrubber)
               (lambda () (cl-incf spawned) 'proc))
              ((symbol-function 'process-live-p) (lambda (_) live))
              ((symbol-function 'process-status) (lambda (_) 'exit))
              ((symbol-function 'process-exit-status) (lambda (_) 0))
              ((symbol-function 'process-buffer) (lambda (_) nil))
              ((symbol-function 'message) #'ignore))
      (setq live nil)
      (agent-log-redact--request-scrub)
      (setq live t)
      (agent-log-redact--request-scrub)
      (agent-log-redact--request-scrub)
      (should (= spawned 1))
      (should agent-log-redact--scrubber-rerun)
      (setq live nil)
      (agent-log-redact--scrubber-sentinel 'proc "finished\n")
      (should (= spawned 2))
      (should-not agent-log-redact--scrubber-rerun))))

(ert-deftest agent-log-test-redact-scrubber-sentinel/keeps-output-on-failure ()
  "Name the last output line and keep the buffer when the scrub fails."
  (let ((buffer (generate-new-buffer " *scrub-test*"))
        (messages nil))
    (unwind-protect
        (progn
          (with-current-buffer buffer
            (insert "agent-log-redact: failed to scrub x.jsonl: Boom\n"
                    "agent-log-redact: total=2 failed=1\n"))
          (cl-letf (((symbol-function 'process-status) (lambda (_) 'exit))
                    ((symbol-function 'process-exit-status) (lambda (_) 1))
                    ((symbol-function 'process-buffer) (lambda (_) buffer))
                    ((symbol-function 'message)
                     (lambda (fmt &rest args)
                       (push (apply #'format fmt args) messages))))
            (agent-log-redact--scrubber-sentinel 'proc "exited abnormally with code 1\n"))
          (should (buffer-live-p buffer))
          (should (string-match-p "scrub failed (exit 1.*total=2 failed=1"
                                  (car messages))))
      (kill-buffer buffer))))

(ert-deftest agent-log-test-redact-scrubber-sentinel/kills-buffer-on-success ()
  "Report the summary line and kill the buffer when the scrub succeeds."
  (let ((buffer (generate-new-buffer " *scrub-test*"))
        (messages nil))
    (with-current-buffer buffer
      (insert "agent-log-redact: total=2 failed=0\n"))
    (cl-letf (((symbol-function 'process-status) (lambda (_) 'exit))
              ((symbol-function 'process-exit-status) (lambda (_) 0))
              ((symbol-function 'process-buffer) (lambda (_) buffer))
              ((symbol-function 'message)
               (lambda (fmt &rest args)
                 (push (cons inhibit-message (apply #'format fmt args))
                       messages))))
      (agent-log-redact--scrubber-sentinel 'proc "finished\n"))
    (should-not (buffer-live-p buffer))
    (should (car (car messages)))
    (should (string-match-p "scrub finished: .*failed=0" (cdr (car messages))))))

(ert-deftest agent-log-test-redact-text/private-key-block ()
  "Redact a complete multi-line private-key block."
  (let* ((marker (concat "PRIV" "ATE KEY-----"))
         (block (concat "-----BEG" "IN RSA " marker "\nabc\ndef\n"
                        "-----EN" "D RSA " marker)))
    (should (string-match-p
             "\\`x \\[REDACTED:private-key:[^]]+\\] y\\'"
             (agent-log-redact-text (concat "x " block " y"))))))

(ert-deftest agent-log-test-redact-jsonl-line/preserves-opaque-values ()
  "Leaves opaque JSON values byte-identical when only they match."
  (let* ((secret (concat "sk-" (make-string 24 ?a)))
         (google-key (concat "AIza" (make-string 35 ?A)))
         (line (format (concat "{\"type\":\"response_item\",\"payload\":"
                               "{\"encrypted_content\":\"%s\","
                               "\"signature\":\"%s\","
                               "\"thinking_signature\":\"%s\","
                               "\"nonce\":\"%s\","
                               "\"mac\":\"%s\","
                               "\"tag\":\"%s\"}}")
                       secret google-key secret secret secret secret)))
    (should (equal (agent-log-redact--scrub-jsonl-line line) line))))

(ert-deftest agent-log-test-redact-jsonl-line/redacts-plaintext-siblings ()
  "Redacts plaintext while preserving sibling opaque values."
  (let* ((secret (concat "sk-" (make-string 24 ?a)))
         (line (format (concat "{\"type\":\"response_item\",\"payload\":"
                               "{\"encrypted_content\":\"%s\","
                               "\"text\":\"token %s\"}}")
                       secret secret))
         (scrubbed (agent-log-redact--scrub-jsonl-line line))
         (obj (json-parse-string scrubbed
                                 :object-type 'hash-table
                                 :array-type 'array))
         (payload (gethash "payload" obj)))
    (should-not (equal scrubbed line))
    (should (equal (gethash "encrypted_content" payload) secret))
    (should (string-match-p "\\[REDACTED:sk-api-key:"
                            (gethash "text" payload)))))

(ert-deftest agent-log-test-redact-jsonl-line/preserves-base64-image-data ()
  "Leaves a base64 image source byte-identical even when patterns match.
Matches inside randomized image bytes corrupt the base64 and break
session resume; the entire `type:base64' block must be preserved."
  (let* ((fake-key (concat "AK" "IA" (make-string 16 ?A)))
         (data (concat "PADDING" fake-key "PADDING"))
         (line (format (concat "{\"type\":\"image\",\"source\":"
                               "{\"type\":\"base64\","
                               "\"media_type\":\"image/png\","
                               "\"data\":\"%s\"}}")
                       data)))
    (should (equal (agent-log-redact--scrub-jsonl-line line) line))))

;;;; Summary display

(defun agent-log-test--count-summary-lines ()
  "Return the number of rendered summary blocks in the current buffer."
  (save-excursion
    (goto-char (point-min))
    (let ((count 0))
      (while (re-search-forward "^> \\*\\*Summary\\*\\*:" nil t)
        (cl-incf count))
      count)))

(ert-deftest agent-log-test-maybe-insert-summary/no-duplicate-with-embedded ()
  "Does not duplicate a summary already embedded in the rendered file.
Rendered files now embed the summary block, so the display-time
insertion must not add a second copy."
  (let ((index (make-hash-table :test #'equal)))
    (puthash "s1" (list :summary "Test summary text.") index)
    (cl-letf (((symbol-function 'agent-log--read-index)
               (lambda () index)))
      (with-temp-buffer
        (insert "# Session: proj — 2026-06-07\n\n")
        (insert "> **Summary**: Test summary text.\n\n")
        (insert "## User\n\nhello\n")
        (agent-log--maybe-insert-summary "s1")
        (should (= (agent-log-test--count-summary-lines) 1))))))

(ert-deftest agent-log-test-maybe-insert-summary/inserts-when-absent ()
  "Inserts the summary when the rendered file lacks one.
Older rendered files without an embedded summary must still gain one at
display time."
  (let ((index (make-hash-table :test #'equal)))
    (puthash "s1" (list :summary "Test summary text.") index)
    (cl-letf (((symbol-function 'agent-log--read-index)
               (lambda () index)))
      (with-temp-buffer
        (insert "# Session: proj — 2026-06-07\n\n")
        (insert "## User\n\nhello\n")
        (agent-log--maybe-insert-summary "s1")
        (should (= (agent-log-test--count-summary-lines) 1))
        (goto-char (point-min))
        (should (re-search-forward
                 "^> \\*\\*Summary\\*\\*: Test summary text\\." nil t))))))

;;;;; Live-session annotation

(ert-deftest agent-log-test-build-candidates/annotates-live-sessions ()
  "Tag live sessions with their state from the live-info function."
  (let* ((backend agent-log-claude--instance)
         (sessions
          `(("live-1" :display "hello" :timestamp 1700000000000
             :project "/tmp/p" :file "/tmp/live-1.jsonl" :backend ,backend)
            ("dead-1" :display "bye" :timestamp 1700000000000
             :project "/tmp/p" :file "/tmp/dead-1.jsonl" :backend ,backend)))
         (agent-log-live-session-info-table-function nil)
         (agent-log-live-session-info-function
          (lambda (key id)
            (when (and (eq key 'claude-code) (equal id "live-1"))
              (list :buffer (current-buffer) :state 'busy)))))
    (cl-letf (((symbol-function 'agent-log--read-index)
               (lambda () (make-hash-table :test #'equal)))
              ((symbol-function 'agent-log--session-size-label)
               (lambda (_meta) "1k")))
      (let* ((candidates (agent-log--build-candidates sessions))
             (live-label (car (nth 0 candidates)))
             (dead-label (car (nth 1 candidates))))
        (should (string-match-p "\\[busy\\]" live-label))
        (should-not (string-match-p "\\[" dead-label))))))

(ert-deftest agent-log-test-build-candidates/snapshots-live-sessions-once ()
  "Use one bulk live-state snapshot for every browser candidate."
  (let* ((backend agent-log-claude--instance)
         (sessions
          `(("live-1" :display "hello" :timestamp 1700000000000
             :project "/tmp/p" :file "/tmp/live-1.jsonl" :backend ,backend)
            ("dead-1" :display "bye" :timestamp 1700000000000
             :project "/tmp/p" :file "/tmp/dead-1.jsonl" :backend ,backend)))
         (table (make-hash-table :test #'equal))
         (calls 0)
         (agent-log-live-session-info-table-function
          (lambda ()
            (cl-incf calls)
            table))
         (agent-log-live-session-info-function
          (lambda (&rest _)
            (ert-fail "Point lookup ran despite installed bulk snapshot"))))
    (puthash '(claude-code . "live-1")
             (list :buffer (current-buffer) :state 'busy)
             table)
    (cl-letf (((symbol-function 'agent-log--read-index)
               (lambda () (make-hash-table :test #'equal)))
              ((symbol-function 'agent-log--session-size-label)
               (lambda (_meta) "1k")))
      (let ((candidates (agent-log--build-candidates sessions)))
        (should (= calls 1))
        (should (string-match-p "\\[busy\\]" (car (nth 0 candidates))))
        (should-not (string-match-p "\\[" (car (nth 1 candidates))))))))

(defun agent-log-test--date-column (label)
  "Return the display column where LABEL's date column starts."
  (let ((pos (string-match "[0-9]\\{4\\}-[0-9]\\{2\\}-[0-9]\\{2\\} " label)))
    (should pos)
    (string-width (substring label 0 pos))))

(ert-deftest agent-log-test-build-candidates/aligns-columns-across-live-tags ()
  "Keep every column aligned whether or not a row carries a live tag.
The live-state tag is a column like any other, so it must occupy the
same width on every row and must be charged against the summary budget."
  (let* ((backend agent-log-claude--instance)
         (display (make-string 400 ?x))
         (sessions
          `(("busy-1" :display ,display :timestamp 1700000000000
             :project "/tmp/p" :file "/tmp/busy-1.jsonl" :backend ,backend)
            ("waiting-1" :display ,display :timestamp 1700000000000
             :project "/tmp/p" :file "/tmp/waiting-1.jsonl" :backend ,backend)
            ("dead-1" :display ,display :timestamp 1700000000000
             :project "/tmp/p" :file "/tmp/dead-1.jsonl" :backend ,backend)))
         (table (make-hash-table :test #'equal))
         (agent-log-live-session-info-table-function (lambda () table)))
    (puthash '(claude-code . "busy-1")
             (list :buffer (current-buffer) :state 'busy) table)
    (puthash '(claude-code . "waiting-1")
             (list :buffer (current-buffer) :state 'waiting) table)
    (cl-letf (((symbol-function 'agent-log--read-index)
               (lambda () (make-hash-table :test #'equal)))
              ((symbol-function 'agent-log--session-size-label)
               (lambda (_meta) "1k")))
      (let* ((labels (mapcar #'car (agent-log--build-candidates sessions)))
             (columns (mapcar #'agent-log-test--date-column labels))
             (widths (mapcar #'string-width labels)))
        (should (equal columns (make-list 3 (car columns))))
        (should (equal widths (make-list 3 (car widths))))))))

(defun agent-log-test--project-sessions (&rest projects)
  "Return one browser session per project directory in PROJECTS."
  (let ((backend agent-log-claude--instance)
        (n 0))
    (mapcar (lambda (project)
              (list (format "s%d" (cl-incf n))
                    :display "hello" :timestamp 1700000000000
                    :project project
                    :file (format "/tmp/s%d.jsonl" n)
                    :backend backend))
            projects)))

(defun agent-log-test--project-labels (sessions max-width frame-width
                                                &optional summary)
  "Return browser labels for SESSIONS in a FRAME-WIDTH-column frame.
Bind `agent-log-project-column-max-width' to MAX-WIDTH.  When SUMMARY
is non-nil, every session has it as its one-line summary; otherwise
every session shows its first prompt."
  (let ((agent-log-project-column-max-width max-width)
        (agent-log-live-session-info-table-function nil)
        (agent-log-live-session-info-function nil)
        (index (make-hash-table :test #'equal)))
    (when summary
      (dolist (session sessions)
        (puthash (car session) (list :summary-oneline summary) index)))
    (cl-letf (((symbol-function 'agent-log--read-index) (lambda () index))
              ((symbol-function 'agent-log--session-size-label)
               (lambda (_meta) "1k"))
              ((symbol-function 'image-type-available-p) #'ignore)
              ((symbol-function 'frame-width)
               (lambda (&optional _frame) frame-width)))
      (mapcar #'car (agent-log--build-candidates sessions)))))

(defun agent-log-test--long-project-sessions ()
  "Return two sessions, the second with a 40-column project name."
  (agent-log-test--project-sessions
   "/tmp/short" (concat "/tmp/" (make-string 40 ?z))))

(ert-deftest agent-log-test-build-candidates/caps-project-column-width ()
  "Bound the project column when a long name would truncate summaries."
  (let ((labels (agent-log-test--project-labels
                 (agent-log-test--long-project-sessions) 10 40
                 (make-string 20 ?s))))
    (should (equal (mapcar #'string-width labels)
                   (make-list 2 (string-width (car labels)))))
    (should (string-match-p "…" (nth 1 labels)))
    (should-not (string-match-p (make-string 11 ?z) (nth 1 labels)))))

(ert-deftest agent-log-test-build-candidates/widens-project-column-when-room ()
  "Show a long project name in full when summaries still fit whole."
  (let ((labels (agent-log-test--project-labels
                 (agent-log-test--long-project-sessions) 10 200 "summary")))
    (should (string-match-p (make-string 40 ?z) (nth 1 labels)))
    (should-not (string-match-p "…" (nth 1 labels)))
    (should (string-match-p "summary" (nth 1 labels)))))

(ert-deftest agent-log-test-build-candidates/widens-project-column-to-room-left ()
  "Grow the project column only as far as keeps summaries whole."
  ;; Other columns take 28 and the summary 7, so a 65-column frame
  ;; leaves 30 for the project: 10 short of the full name.
  (let ((labels (agent-log-test--project-labels
                 (agent-log-test--long-project-sessions) 10 65 "summary")))
    (should (string-match-p "summary" (nth 1 labels)))
    (should (string-match-p (make-string 29 ?z) (nth 1 labels)))
    (should-not (string-match-p (make-string 31 ?z) (nth 1 labels)))))

(ert-deftest agent-log-test-build-candidates/prompt-does-not-limit-project-column ()
  "Ignore first prompts, which have no summary yet, when sizing the project."
  (let ((sessions (agent-log-test--long-project-sessions)))
    (plist-put (cdr (car sessions)) :display (make-string 300 ?p))
    (let ((labels (agent-log-test--project-labels sessions 10 100)))
      (should (string-match-p (make-string 40 ?z) (nth 1 labels)))
      (should (string-match-p "p…\"" (car labels))))))

(ert-deftest agent-log-test-build-candidates/uncapped-project-column-width ()
  "Size the project column to the longest name when no maximum is set."
  (let ((sessions (agent-log-test--project-sessions
                   "/tmp/short"
                   (concat "/tmp/" (make-string 40 ?z))))
        (agent-log-project-column-max-width nil)
        (agent-log-live-session-info-table-function nil)
        (agent-log-live-session-info-function nil))
    (cl-letf (((symbol-function 'agent-log--read-index)
               (lambda () (make-hash-table :test #'equal)))
              ((symbol-function 'agent-log--session-size-label)
               (lambda (_meta) "1k")))
      (let ((labels (mapcar #'car (agent-log--build-candidates sessions))))
        (should (string-match-p (make-string 40 ?z) (nth 1 labels)))
        (should (equal (mapcar #'string-width labels)
                       (make-list 2 (string-width (car labels)))))))))

;;;;; Agent bridge

(require 'agent-log-agent nil t)

(defmacro agent-log-test--with-agent-session (id &rest body)
  "Run BODY in a fake live agent session buffer carrying ID.
Anaphorically bind `buf' to that buffer.  Skip the test when the
optional agent bridge is not loadable, as on CI without the sibling
agent checkout.  Stub `agent-backend' so the bridge treats every
backend as registered by agent."
  (declare (indent 1))
  `(progn
     (skip-unless (featurep 'agent-log-agent))
     (let ((buf (generate-new-buffer " *agent-log-agent-test*")))
       (unwind-protect
           (progn
             (with-current-buffer buf
               (setq-local agent--session
                           (agent-session-create
                            :backend 'claude-code
                            :directory "~/project/"
                            :id ,id)))
             (cl-letf (((symbol-function 'agent-session-buffers)
                        (lambda () (list buf)))
                       ((symbol-function 'agent-session-display-state)
                        (lambda (&rest _) 'waiting))
                       ((symbol-function 'agent-backend)
                        (lambda (_key) t)))
               ,@body))
         (kill-buffer buf)))))

(ert-deftest agent-log-test-agent-bridge/session-info ()
  "Report the live buffer and state for a matching session."
  (agent-log-test--with-agent-session "sid-1"
    (let ((info (agent-log-agent--session-info 'claude-code "sid-1")))
      (should (eq (plist-get info :state) 'waiting))
      (should (buffer-live-p (plist-get info :buffer))))
    (should-not (agent-log-agent--session-info 'claude-code "other"))
    (should-not (agent-log-agent--session-info 'codex "sid-1"))))

(ert-deftest agent-log-test-agent-bridge/session-info-table ()
  "Snapshot live session identities and states in one registry pass."
  (agent-log-test--with-agent-session "sid-1"
    (let* ((table (agent-log-agent--session-info-table))
           (info (gethash '(claude-code . "sid-1") table)))
      (should (eq (hash-table-test table) 'equal))
      (should (eq (plist-get info :state) 'waiting))
      (should (eq (plist-get info :buffer) buf)))))

(ert-deftest agent-log-test-agent-bridge/current-buffer-session-file ()
  "Resolve the transcript from the agent-recorded id."
  (agent-log-test--with-agent-session "sid-1"
    (with-current-buffer buf
      (cl-letf (((symbol-function 'agent-log--find-session-file)
                 (lambda (_backend id)
                   (when (equal id "sid-1") "/tmp/sid-1.jsonl"))))
        (should (equal (agent-log--current-buffer-session-file
                        agent-log-claude--instance)
                       "/tmp/sid-1.jsonl"))))))

(ert-deftest agent-log-test-agent-bridge/current-buffer-falls-back-without-id ()
  "Fall back to the backend heuristics when agent knows no id."
  (agent-log-test--with-agent-session nil
    (with-current-buffer buf
      (let (heuristics-ran)
        (cl-letf (((symbol-function 'agent-log--find-session-file)
                   (lambda (_backend _id) "/tmp/wrong.jsonl"))
                  ((symbol-function 'claude-code--extract-directory-from-buffer-name)
                   (lambda (_name)
                     (setq heuristics-ran t)
                     "/nonexistent-agent-log-test/"))
                  ((symbol-function 'agent-log--read-sessions)
                   (lambda (_backend) nil)))
          (should-not (agent-log--current-buffer-session-file
                       agent-log-claude--instance))
          (should heuristics-ran))))))

(ert-deftest agent-log-test-agent-bridge/active-session-ids ()
  "Report live ids from agent's session structs when agent is loaded."
  (agent-log-test--with-agent-session "sid-1"
    (should (equal (agent-log--active-session-ids
                    agent-log-claude--instance)
                   '("sid-1")))))

(ert-deftest agent-log-test-agent-bridge/resume-live-switches ()
  "Switch to the live buffer instead of resuming a duplicate."
  (agent-log-test--with-agent-session "sid-1"
    (let (started shown)
      (cl-letf (((symbol-function 'agent-start-session)
                 (lambda (&rest args) (setq started args)))
                ((symbol-function 'pop-to-buffer)
                 (lambda (b &rest _) (setq shown b))))
        (agent-log--resume-session agent-log-claude--instance "sid-1")
        (should (eq shown buf))
        (should-not started)))))

(ert-deftest agent-log-test-agent-bridge/resume-inactive-routes-through-agent ()
  "Route the resume of an inactive session through `agent-start-session'."
  (agent-log-test--with-agent-session "other-id"
    (let (started)
      (cl-letf (((symbol-function 'agent-start-session)
                 (lambda (session &rest options)
                   (setq started (cons session options))
                   (generate-new-buffer " *stub-live*")))
                ((symbol-function 'agent-log-claude--session-project-directory)
                 (lambda (_id) "/tmp/project/")))
        (agent-log--resume-session agent-log-claude--instance "sid-9")
        (should started)
        (let ((session (car started)))
          (should (eq (agent-session-backend session) 'claude-code))
          (should (equal (agent-session-directory session) "/tmp/project/")))
        (should (equal (plist-get (cdr started) :resume-id) "sid-9"))))))

(ert-deftest agent-log-test-agent-bridge/resume-without-agent-backend-falls-back ()
  "Run the direct resume path when agent does not register the backend."
  (skip-unless (featurep 'agent-log-agent))
  (let (direct
        (real-require (symbol-function 'require)))
    (cl-letf (((symbol-function 'agent-backend) (lambda (_key) nil))
              ((symbol-function 'agent-log-agent--session-info)
               (lambda (&rest _) nil))
              ((symbol-function 'require)
               (lambda (feature &optional filename noerror)
                 (if (eq feature 'claude-code)
                     t
                   (funcall real-require feature filename noerror))))
              ((symbol-function 'claude-code--start)
               (lambda (&rest args) (setq direct (or args '(nil)))))
              ((symbol-function 'agent-log-claude--session-project-directory)
               (lambda (_id) nil)))
      (agent-log--resume-session agent-log-claude--instance "sid-9")
      (should direct))))

(provide 'agent-log-test)
;;; agent-log-test.el ends here
