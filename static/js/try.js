/* Browser playground UI, sample generator, and Web Worker bridge. */
(function () {
  "use strict";

  var app = document.getElementById("playground-app");
  if (!app) {
    return;
  }

  var MAX_FILES = 50;
  var MAX_TOTAL_BYTES = 1048576;
  var MAX_UPDATED_BYTES = 2097152;
  var MAX_PATH_LENGTH = 100;
  var MAX_REPLACEMENT_LENGTH = 100;
  var MAX_RENDER_CHARS = 262144;
  var MAX_GUTTER_LINES = 10000;
  var MAX_HIGHLIGHT_SPANS = 2000;
  var MAX_DIFF_RENDER_LINES = 2000;
  var RUN_TIMEOUT_MS = 15000;
  // The build fills in the worker's content hash, so a browser that cached the
  // worker of an earlier release never pairs it with this page.
  var WORKER_URL = "/try/worker.js?v=__WORKER_HASH__";
  var SAMPLES_URL = "/samples/manifest.json";
  var VALID_PATH_RE = /^[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)?$/;
  var CONTROL_CHAR_RE = /[\u0000-\u001F\u007F-\u009F]/;
  // Characters that change how text is shown without being visible: controls,
  // lone CR, Unicode line/paragraph separators, zero-width characters, bidi
  // overrides and Unicode tag characters. Output shows them as [U+XXXX] so a
  // file can't make a diff look different from what it holds. Tab and newline
  // (after CRLF normalisation) are left alone.
  var INVISIBLE_RE =
    /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u00AD\u061C\u180E\u200B-\u200F\u2028-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\u{E0000}-\u{E007F}]/gu;
  var CUT_SHORT_NOTE = "\n[Output cut short at the playground limit.]\n";
  // Names such as __proto__ corrupt Pyodide's in-memory file system, which
  // keeps a folder's entries in a plain JavaScript object.
  var RESERVED_NAMES = Object.getOwnPropertyNames(Object.prototype);

  var ALNUM_SET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ" + "abcdefghijklmnopqrstuvwxyz";
  var UPPER_SET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  var HEX_SET = "0123456789abcdef";
  var SAFE_WORDS = [
    "test_",
    "mock_",
    "fake_",
    "example",
    "changeme",
    "placeholder",
    "your_",
    "redacted",
    "xxx",
    "dummy",
    "sample",
    "secret",
    "password",
  ];

  var SEVERITY_CLASSES = Object.create(null);
  SEVERITY_CLASSES["[CRITICAL]"] = "sev-critical";
  SEVERITY_CLASSES["[HIGH]"] = "sev-high";
  SEVERITY_CLASSES["[MEDIUM]"] = "sev-medium";
  SEVERITY_CLASSES["[LOW]"] = "sev-low";
  SEVERITY_CLASSES["[REDACTED]"] = "redacted-mark";
  var TOKEN_SPLIT_RE = /(\[(?:CRITICAL|HIGH|MEDIUM|LOW|REDACTED)\])/;

  var statusEl = document.getElementById("try-status");
  var tablistEl = document.getElementById("try-tablist");
  var tabpanelEl = document.getElementById("try-tabpanel");
  var gutterEl = document.getElementById("try-gutter");
  var editorEl = document.getElementById("try-editor");
  var addFileBtn = document.getElementById("try-add-file-btn");
  var deleteFileBtn = document.getElementById("try-delete-file-btn");
  var resetBtn = document.getElementById("try-reset-btn");
  var addFormEl = document.getElementById("try-add-form");
  var newNameEl = document.getElementById("try-new-filename");
  var cancelFileBtn = document.getElementById("try-cancel-file-btn");
  var fileErrorEl = document.getElementById("try-file-error");
  var modeDryEl = document.getElementById("try-mode-dry");
  var modeFixEl = document.getElementById("try-mode-fix");
  var formatEl = document.getElementById("try-format");
  var replaceWithEl = document.getElementById("try-replace-with");
  var replacementWrapEl = document.getElementById("try-replacement-wrap");
  var replacementEl = document.getElementById("try-replacement");
  var scanJsonEl = document.getElementById("try-scan-json");
  var cmdPreviewEl = document.getElementById("try-cmd-preview");
  var runBtn = document.getElementById("try-run-btn");
  var exitLineEl = document.getElementById("try-exit-line");
  var outputTitleEl = document.getElementById("try-output-title");
  var stdoutWrapEl = document.getElementById("try-stdout-wrap");
  var stdoutEl = document.getElementById("try-stdout");
  var stderrWrapEl = document.getElementById("try-stderr-wrap");
  var stderrEl = document.getElementById("try-stderr");
  var rootNoteEl = document.getElementById("try-root-note");
  var diffsWrapEl = document.getElementById("try-diffs-wrap");
  var diffsEl = document.getElementById("try-diffs");
  var backupsWrapEl = document.getElementById("try-backups-wrap");
  var backupsEl = document.getElementById("try-backups");

  var templates = null;
  var files = [];
  var activePath = "";
  var worker = null;
  var runtimeReady = false;
  var loading = false;
  var running = false;
  var nextRunId = 1;
  var activeRunId = 0;
  var activeRunIsFix = false;
  var activeTimeout = null;
  var lastGutterLines = 0;
  var utf8Encoder = new TextEncoder();

  // The page's Content Security Policy requires Trusted Types, so script URLs
  // need a policy. This one allows the playground worker and nothing else.
  var workerUrlPolicy = null;
  if (window.trustedTypes && window.trustedTypes.createPolicy) {
    workerUrlPolicy = window.trustedTypes.createPolicy("credactor-worker", {
      createScriptURL: function (url) {
        if (url !== WORKER_URL) {
          throw new TypeError("Blocked script URL: " + url);
        }
        return url;
      },
    });
  }

  function isValidPath(relPath, maxLen) {
    var limit = typeof maxLen === "number" ? maxLen : MAX_PATH_LENGTH;
    if (typeof relPath !== "string" || relPath.length > limit || !VALID_PATH_RE.test(relPath)) {
      return false;
    }
    var parts = relPath.split("/");
    for (var i = 0; i < parts.length; i += 1) {
      if (
        !parts[i] ||
        parts[i] === "." ||
        parts[i] === ".." ||
        parts[i] === ".git" ||
        RESERVED_NAMES.indexOf(parts[i]) !== -1
      ) {
        return false;
      }
    }
    return true;
  }

  function showInvisible(text) {
    return text.replace(/\r\n/g, "\n").replace(INVISIBLE_RE, function (ch) {
      return "[U+" + ch.codePointAt(0).toString(16).toUpperCase().padStart(4, "0") + "]";
    });
  }

  // A Python traceback ends with the actual error, so keep the end of it.
  function lastChars(text, limit) {
    return text.length > limit ? "[...]\n" + text.slice(-limit) : text;
  }

  function capText(text, limit) {
    return text.length > limit ? text.slice(0, limit) + CUT_SHORT_NOTE : text;
  }

  function randomChars(alphabet, count) {
    var result = "";
    var limit = Math.floor(256 / alphabet.length) * alphabet.length;
    var buf = new Uint8Array(64);
    while (result.length < count) {
      crypto.getRandomValues(buf);
      for (var i = 0; i < buf.length && result.length < count; i += 1) {
        if (buf[i] < limit) {
          result += alphabet.charAt(buf[i] % alphabet.length);
        }
      }
    }
    return result;
  }

  function shannonEntropy(text) {
    if (!text) {
      return 0;
    }
    var counts = Object.create(null);
    for (var i = 0; i < text.length; i += 1) {
      var ch = text.charAt(i);
      counts[ch] = (counts[ch] || 0) + 1;
    }
    var total = text.length;
    var entropy = 0;
    var keys = Object.keys(counts);
    for (var j = 0; j < keys.length; j += 1) {
      var p = counts[keys[j]] / total;
      entropy -= p * Math.log2(p);
    }
    return entropy;
  }

  function hasSafeWord(value) {
    var low = value.toLowerCase();
    for (var i = 0; i < SAFE_WORDS.length; i += 1) {
      if (low.indexOf(SAFE_WORDS[i]) !== -1) {
        return true;
      }
    }
    return false;
  }

  function generateHighEntropy(len, minEntropy) {
    for (var attempt = 0; attempt < 100; attempt += 1) {
      var candidate = randomChars(ALNUM_SET, len);
      if (!hasSafeWord(candidate) && shannonEntropy(candidate) >= minEntropy) {
        return candidate;
      }
    }
    return randomChars(ALNUM_SET, len);
  }

  function generatePrefixed(prefix, alphabet, len) {
    for (var attempt = 0; attempt < 100; attempt += 1) {
      var val = prefix + randomChars(alphabet, len);
      if (!hasSafeWord(val)) {
        return val;
      }
    }
    return prefix + randomChars(alphabet, len);
  }

  function buildGeneratedFiles() {
    if (!templates) {
      return [];
    }
    var replacements = {
      "%%GH%%": generatePrefixed("ghp_", ALNUM_SET, 36),
      "%%AW1%%": generatePrefixed("AKIA", UPPER_SET, 16),
      "%%PW1%%": generateHighEntropy(18, 3.8),
      "%%DB%%": "postgresql://app_user:" + generateHighEntropy(16, 3.5) + "@db.internal.example:5432/app",
      "%%SH%%": randomChars(HEX_SET, 40),
      "%%IG%%": generatePrefixed("ghp_", ALNUM_SET, 36),
      "%%AW2%%": generatePrefixed("AKIA", UPPER_SET, 16),
      "%%PW2%%": generateHighEntropy(18, 3.8),
      "%%SU%%": generatePrefixed("ghp_", ALNUM_SET, 36),
    };
    var keys = Object.keys(replacements);
    var out = [];
    for (var i = 0; i < templates.length; i += 1) {
      var text = templates[i].content;
      for (var k = 0; k < keys.length; k += 1) {
        text = text.split(keys[k]).join(replacements[keys[k]]);
      }
      out.push({ path: templates[i].path, content: text });
    }
    return out;
  }

  function findFile(relPath) {
    for (var i = 0; i < files.length; i += 1) {
      if (files[i].path === relPath) {
        return files[i];
      }
    }
    return null;
  }

  function totalFileBytesExceed(list, limit) {
    var minUnits = 0;
    for (var k = 0; k < list.length; k += 1) {
      minUnits += list[k].content.length;
      if (minUnits > limit) {
        return true;
      }
    }
    var total = 0;
    for (var i = 0; i < list.length; i += 1) {
      total += utf8Encoder.encode(list[i].content).length;
      if (total > limit) {
        return true;
      }
    }
    return false;
  }

  function validateFileName(name) {
    if (!name || !VALID_PATH_RE.test(name)) {
      return "Use letters, digits, dots, underscores or hyphens, with at most one /.";
    }
    if (name.length > MAX_PATH_LENGTH) {
      return "Keep the name to " + MAX_PATH_LENGTH + " characters or fewer.";
    }
    var nameParts = name.split("/");
    for (var r = 0; r < nameParts.length; r += 1) {
      if (RESERVED_NAMES.indexOf(nameParts[r]) !== -1) {
        return nameParts[r] + " is a reserved name. Pick another.";
      }
    }
    if (!isValidPath(name)) {
      return "A name can't contain an empty part, . or .., or a .git folder.";
    }
    if (findFile(name)) {
      return "A file named " + name + " already exists.";
    }
    var slash = name.indexOf("/");
    if (slash !== -1 && findFile(name.slice(0, slash))) {
      return "There is already a file named " + name.slice(0, slash) + ", so it can't be a folder.";
    }
    for (var j = 0; j < files.length; j += 1) {
      if (files[j].path.indexOf(name + "/") === 0) {
        return "There is already a folder named " + name + ".";
      }
    }
    if (files.length >= MAX_FILES) {
      return "Cannot exceed " + MAX_FILES + " files.";
    }
    return "";
  }

  function showFileError(msg) {
    if (!msg) {
      fileErrorEl.textContent = "";
      fileErrorEl.hidden = true;
      return;
    }
    fileErrorEl.textContent = msg;
    fileErrorEl.hidden = false;
  }

  function countLinesCapped(text, cap) {
    var count = 1;
    var pos = 0;
    while (count <= cap) {
      var idx = text.indexOf("\n", pos);
      if (idx === -1) {
        break;
      }
      count += 1;
      pos = idx + 1;
    }
    return count;
  }

  function updateGutter() {
    var lines = countLinesCapped(editorEl.value, MAX_GUTTER_LINES);
    if (lines !== lastGutterLines) {
      lastGutterLines = lines;
      var shown = Math.min(lines, MAX_GUTTER_LINES);
      var nums = [];
      for (var i = 1; i <= shown; i += 1) {
        nums.push(String(i));
      }
      if (lines > MAX_GUTTER_LINES) {
        nums.push("...");
      }
      gutterEl.textContent = nums.join("\n");
    }
    gutterEl.scrollTop = editorEl.scrollTop;
  }

  function selectTab(relPath, moveFocus) {
    var entry = findFile(relPath);
    if (!entry && files.length > 0) {
      entry = files[0];
    }
    activePath = entry ? entry.path : "";
    editorEl.value = entry ? entry.content : "";
    editorEl.disabled = !entry;
    deleteFileBtn.disabled = running || files.length <= 1;
    updateGutter();

    var tabButtons = tablistEl.querySelectorAll('[role="tab"]');
    for (var i = 0; i < tabButtons.length; i += 1) {
      var btn = tabButtons[i];
      var selected = btn.dataset.path === activePath;
      btn.setAttribute("aria-selected", selected ? "true" : "false");
      btn.tabIndex = selected ? 0 : -1;
      if (selected) {
        tabpanelEl.setAttribute("aria-labelledby", btn.id);
        if (moveFocus) {
          btn.focus();
        }
      }
    }
  }

  function renderTabs() {
    while (tablistEl.firstChild) {
      tablistEl.removeChild(tablistEl.firstChild);
    }
    for (var i = 0; i < files.length; i += 1) {
      var f = files[i];
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "try-tab";
      btn.id = "try-tab-" + i;
      btn.setAttribute("role", "tab");
      btn.setAttribute("aria-controls", "try-tabpanel");
      btn.dataset.path = f.path;
      btn.textContent = f.path;
      tablistEl.appendChild(btn);
    }
    selectTab(activePath, false);
  }

  function quoteArg(arg) {
    if (arg === "" || /[^A-Za-z0-9_./:-]/.test(arg)) {
      return "'" + arg.replace(/'/g, "'\"'\"'") + "'";
    }
    return arg;
  }

  function buildArgs() {
    var args = [];
    if (modeFixEl.checked) {
      args.push("--fix-all", "--yes");
    } else {
      args.push("--dry-run");
    }
    var fmt = formatEl.value;
    if (fmt && fmt !== "text") {
      args.push("--format", fmt);
    }
    var replaceMode = replaceWithEl.value;
    if (modeFixEl.checked || replaceMode !== "sentinel") {
      if (replaceMode !== "sentinel") {
        args.push("--replace-with", replaceMode);
      }
      if (replaceMode === "custom") {
        // One token with "=", so the value can never be read as another option.
        args.push("--replacement=" + replacementEl.value);
      }
    }
    if (scanJsonEl.checked) {
      args.push("--scan-json");
    }
    return args;
  }

  function updateCommandPreview() {
    var customSelected = replaceWithEl.value === "custom";
    replacementWrapEl.hidden = !customSelected;
    var args = buildArgs();
    var parts = ["credactor"];
    for (var i = 0; i < args.length; i += 1) {
      parts.push(quoteArg(args[i]));
    }
    parts.push(".");
    cmdPreviewEl.textContent = parts.join(" ");
  }

  function clearOutputs() {
    outputTitleEl.hidden = true;
    stdoutWrapEl.hidden = true;
    stderrWrapEl.hidden = true;
    rootNoteEl.hidden = true;
    diffsWrapEl.hidden = true;
    backupsWrapEl.hidden = true;
    stdoutEl.textContent = "";
    stderrEl.textContent = "";
    while (diffsEl.firstChild) {
      diffsEl.removeChild(diffsEl.firstChild);
    }
    while (backupsEl.firstChild) {
      backupsEl.removeChild(backupsEl.firstChild);
    }
  }

  function renderTokenizedText(container, text) {
    var frag = document.createDocumentFragment();
    var chunks = text.split(TOKEN_SPLIT_RE);
    var spans = 0;
    for (var c = 0; c < chunks.length; c += 1) {
      var part = chunks[c];
      if (!part) {
        continue;
      }
      var cls = SEVERITY_CLASSES[part];
      if (cls && spans < MAX_HIGHLIGHT_SPANS) {
        var span = document.createElement("span");
        span.className = cls;
        span.textContent = part;
        frag.appendChild(span);
        spans += 1;
      } else if (cls) {
        frag.appendChild(document.createTextNode(chunks.slice(c).join("")));
        break;
      } else {
        frag.appendChild(document.createTextNode(part));
      }
    }
    container.appendChild(frag);
  }

  function renderUnifiedDiff(diffText) {
    var pre = document.createElement("pre");
    pre.className = "try-pre try-diff";
    pre.tabIndex = 0;
    var frag = document.createDocumentFragment();
    var cleanDiff = showInvisible(diffText);
    var lines = cleanDiff.split("\n");
    var limit = Math.min(lines.length, MAX_DIFF_RENDER_LINES);
    for (var i = 0; i < limit; i += 1) {
      if (i > 0) {
        frag.appendChild(document.createTextNode("\n"));
      }
      var line = lines[i];
      var span = document.createElement("span");
      if (line.indexOf("@@") === 0) {
        span.className = "diff-hunk";
      } else if (line.indexOf("---") === 0 || line.indexOf("+++") === 0) {
        span.className = "hero-file";
      } else if (line.indexOf("-") === 0) {
        span.className = "diff-del";
      } else if (line.indexOf("+") === 0) {
        span.className = "diff-add";
      }
      span.textContent = line;
      frag.appendChild(span);
    }
    if (lines.length > MAX_DIFF_RENDER_LINES) {
      frag.appendChild(document.createTextNode("\n" + lines.slice(MAX_DIFF_RENDER_LINES).join("\n")));
    }
    pre.appendChild(frag);
    return pre;
  }

  function setRunning(state) {
    // A run writes its result back into the files, so any file add, delete,
    // reset or edit during a run would race with the result. Lock them all.
    running = state;
    resetBtn.disabled = state;
    addFileBtn.disabled = state;
    deleteFileBtn.disabled = state || files.length <= 1;
    editorEl.readOnly = state;
    if (state) {
      addFormEl.hidden = true;
    } else {
      activeRunId = 0;
    }
  }

  function isCount(n) {
    return typeof n === "number" && isFinite(n) && Math.floor(n) === n && n >= 0;
  }

  // The worker is ours, but its output carries text from the user's files, so
  // the page treats every result as untrusted data: it checks the shape,
  // caps the size, and only ever renders text nodes.
  function sanitizeResult(msg) {
    if (!isCount(msg.exitCode) || msg.exitCode > 255) {
      return null;
    }
    var clean = { exitCode: msg.exitCode, stdout: "", stderr: "", diffs: [], backups: [], updatedFiles: [] };
    var streams = ["stdout", "stderr"];
    for (var s = 0; s < streams.length; s += 1) {
      var value = msg[streams[s]];
      if (value !== undefined && value !== null) {
        if (typeof value !== "string") {
          return null;
        }
        clean[streams[s]] = capText(value, MAX_RENDER_CHARS);
      }
    }
    var lists = ["diffs", "backups", "updatedFiles"];
    for (var l = 0; l < lists.length; l += 1) {
      var listVal = msg[lists[l]];
      if (listVal !== undefined && (!Array.isArray(listVal) || listVal.length > MAX_FILES)) {
        return null;
      }
    }
    var diffBudget = MAX_RENDER_CHARS * 2;
    var diffs = msg.diffs || [];
    for (var d = 0; d < diffs.length; d += 1) {
      if (!diffs[d] || !isValidPath(diffs[d].path) || typeof diffs[d].diff !== "string") {
        return null;
      }
      var diffText = capText(diffs[d].diff, Math.max(diffBudget, 0));
      diffBudget -= diffText.length;
      clean.diffs.push({ path: diffs[d].path, diff: diffText });
    }
    var backups = msg.backups || [];
    for (var b = 0; b < backups.length; b += 1) {
      var bak = backups[b];
      if (
        !bak ||
        !isValidPath(bak.path, MAX_PATH_LENGTH + 20) ||
        !isCount(bak.size) ||
        typeof bak.mode !== "string" ||
        !/^[0-7]{3,4}$/.test(bak.mode)
      ) {
        return null;
      }
      clean.backups.push({ path: bak.path, size: bak.size, mode: bak.mode });
    }
    var updated = msg.updatedFiles || [];
    for (var u = 0; u < updated.length; u += 1) {
      if (!updated[u] || !isValidPath(updated[u].path) || typeof updated[u].content !== "string") {
        return null;
      }
      clean.updatedFiles.push({ path: updated[u].path, content: updated[u].content });
    }
    if (totalFileBytesExceed(clean.updatedFiles, MAX_UPDATED_BYTES)) {
      return null;
    }
    return clean;
  }

  function exitMeaning(code, changedFiles, fixRun) {
    if (code === 0) {
      return changedFiles > 0
        ? "Exit 0: every finding was replaced, in " + changedFiles + " file(s). " +
            "Press Reset files to try another mode."
        : "Exit 0: no findings.";
    }
    if (code === 1) {
      return fixRun
        ? "Exit 1: some findings were not replaced. The tool output below says why."
        : "Exit 1: findings detected.";
    }
    if (code === 2) {
      return "Exit 2: the run stopped with an error. See stderr below.";
    }
    return "Exit " + code + ".";
  }

  function renderRunResult(raw) {
    setRunning(false);
    runBtn.disabled = !runtimeReady;
    clearTimeout(activeTimeout);
    activeTimeout = null;
    clearOutputs();

    var msg = sanitizeResult(raw);
    if (!msg) {
      exitLineEl.textContent = "Run failed.";
      stderrEl.textContent = "The playground received a result it couldn't read, so it showed nothing.";
      stderrWrapEl.hidden = false;
      statusEl.textContent = "Credactor reported an error.";
      return;
    }

    // A .bak file in the diffs is a backup that was overwritten, not a fixed file.
    var fixedFiles = msg.diffs.filter(function (item) {
      return !/\.bak$/.test(item.path);
    }).length;
    exitLineEl.textContent = exitMeaning(msg.exitCode, fixedFiles, activeRunIsFix);

    if (msg.stdout) {
      renderTokenizedText(stdoutEl, showInvisible(msg.stdout));
      stdoutWrapEl.hidden = false;
    }

    if (msg.stderr) {
      stderrEl.textContent = showInvisible(msg.stderr);
      stderrWrapEl.hidden = false;
      if (msg.stderr.indexOf("[WARN] Running as root") !== -1) {
        rootNoteEl.hidden = false;
      }
    }

    if (msg.updatedFiles.length > 0 && msg.diffs.length > 0) {
      for (var u = 0; u < msg.updatedFiles.length; u += 1) {
        var upd = msg.updatedFiles[u];
        var target = findFile(upd.path);
        if (target) {
          target.content = upd.content;
        }
      }
      selectTab(activePath, false);
    }

    if (msg.diffs.length > 0) {
      for (var d = 0; d < msg.diffs.length; d += 1) {
        var item = msg.diffs[d];
        var label = document.createElement("span");
        label.className = "output-label";
        label.textContent = item.path;
        diffsEl.appendChild(label);
        diffsEl.appendChild(renderUnifiedDiff(item.diff));
      }
      diffsWrapEl.hidden = false;
      // The diffs come first after a fix run, so name the report below them.
      outputTitleEl.hidden = stdoutWrapEl.hidden && stderrWrapEl.hidden;
    }

    if (msg.backups.length > 0) {
      for (var b = 0; b < msg.backups.length; b += 1) {
        var bak = msg.backups[b];
        var li = document.createElement("li");
        var code = document.createElement("code");
        code.textContent = bak.path;
        li.appendChild(code);
        li.appendChild(
          document.createTextNode(" (mode " + bak.mode + ", " + bak.size + " bytes)")
        );
        backupsEl.appendChild(li);
      }
      backupsWrapEl.hidden = false;
    }

    statusEl.textContent = "Credactor " + app.dataset.version + " ready.";
  }

  function resetWorkerAfterFailure(message) {
    clearTimeout(activeTimeout);
    activeTimeout = null;
    if (worker) {
      worker.terminate();
      worker = null;
    }
    runtimeReady = false;
    loading = false;
    setRunning(false);
    runBtn.disabled = false;
    statusEl.textContent = message;
    clearOutputs();
    exitLineEl.textContent = "Python is not running. The message above says why.";
  }

  function startWorkerLoad(onReady) {
    if (loading || runtimeReady) {
      if (runtimeReady && onReady) {
        onReady();
      }
      return;
    }
    loading = true;
    runBtn.disabled = true;
    statusEl.textContent = "Starting Web Worker...";

    worker = new Worker(workerUrlPolicy ? workerUrlPolicy.createScriptURL(WORKER_URL) : WORKER_URL);
    worker.onmessage = function (event) {
      var msg = event.data;
      if (!msg || typeof msg !== "object") {
        return;
      }
      if (msg.type === "progress") {
        if (typeof msg.message === "string") {
          statusEl.textContent = capText(msg.message, 200);
          exitLineEl.textContent = capText(msg.message, 200);
        }
      } else if (msg.type === "ready") {
        if (msg.credactorVersion !== app.dataset.version) {
          resetWorkerAfterFailure("This page is from another release. Reload it to try the current one.");
          return;
        }
        loading = false;
        runtimeReady = true;
        statusEl.textContent =
          "Credactor " + capText(String(msg.credactorVersion), 40) +
          " ready on Python " + capText(String(msg.pythonVersion), 40) + ".";
        runBtn.disabled = false;
        if (onReady) {
          onReady();
        }
      } else if (msg.type === "result") {
        // Only the run in progress may change the page. A late result from an
        // earlier run is ignored.
        if (running && msg.id === activeRunId) {
          renderRunResult(msg);
        }
      } else if (msg.type === "error") {
        if (msg.id) {
          if (!running || msg.id !== activeRunId) {
            return;
          }
          setRunning(false);
          runBtn.disabled = !runtimeReady;
          clearTimeout(activeTimeout);
          activeTimeout = null;
          clearOutputs();
          exitLineEl.textContent = "Run failed.";
          stderrEl.textContent =
            typeof msg.message === "string" ? showInvisible(lastChars(msg.message, 4000)) : "Worker error.";
          stderrWrapEl.hidden = false;
          statusEl.textContent = "Credactor reported an error.";
          if (msg.fatal === true) {
            worker.terminate();
            worker = null;
            runtimeReady = false;
            runBtn.disabled = false;
            statusEl.textContent = "Python stopped after an error. Press Run to start it again.";
          }
        } else {
          resetWorkerAfterFailure(
            "Failed to load runtime: " +
              (typeof msg.message === "string" ? showInvisible(lastChars(msg.message, 400)) : "unknown error")
          );
        }
      }
    };
    worker.onerror = function (err) {
      resetWorkerAfterFailure(
        "Worker crashed: " + (err && err.message ? err.message : "unexpected failure")
      );
    };
    worker.postMessage({ type: "init" });
  }

  function executeRun() {
    showFileError("");
    if (totalFileBytesExceed(files, MAX_TOTAL_BYTES)) {
      showFileError("Total file size exceeds 1 MB. Trim the files before running.");
      return;
    }
    if (replaceWithEl.value === "custom") {
      var replacement = replacementEl.value;
      if (!replacement || replacement.length > MAX_REPLACEMENT_LENGTH || CONTROL_CHAR_RE.test(replacement)) {
        showFileError("--replacement needs 1 to " + MAX_REPLACEMENT_LENGTH + " characters.");
        return;
      }
    }
    if (!runtimeReady || !worker) {
      startWorkerLoad(executeRun);
      return;
    }
    if (running) {
      return;
    }
    setRunning(true);
    runBtn.disabled = true;
    var runId = nextRunId++;
    activeRunId = runId;
    var args = buildArgs();
    activeRunIsFix = args.indexOf("--fix-all") !== -1;
    statusEl.textContent = "Running Credactor...";
    exitLineEl.textContent = "Running...";

    activeTimeout = setTimeout(function () {
      resetWorkerAfterFailure(
        "Timed out after 15 seconds. The worker was stopped; press Run to start a fresh one."
      );
      runBtn.disabled = false;
      clearOutputs();
      exitLineEl.textContent = "Timed out after 15 seconds.";
      stderrEl.textContent =
        "Execution exceeded the 15-second playground limit and the Web Worker was terminated.";
      stderrWrapEl.hidden = false;
    }, RUN_TIMEOUT_MS);

    worker.postMessage({
      type: "run",
      id: runId,
      files: files.map(function (f) {
        return { path: f.path, content: f.content };
      }),
      args: args,
    });
  }

  runBtn.addEventListener("click", function () {
    executeRun();
  });

  tablistEl.addEventListener("click", function (event) {
    var btn = event.target.closest('[role="tab"]');
    if (!btn) {
      return;
    }
    showFileError("");
    selectTab(btn.dataset.path, false);
  });

  tablistEl.addEventListener("keydown", function (event) {
    var tabs = Array.prototype.slice.call(tablistEl.querySelectorAll('[role="tab"]'));
    var idx = tabs.indexOf(document.activeElement);
    if (idx === -1 || tabs.length === 0) {
      return;
    }
    var nextIdx = -1;
    if (event.key === "ArrowRight") {
      nextIdx = (idx + 1) % tabs.length;
    } else if (event.key === "ArrowLeft") {
      nextIdx = (idx - 1 + tabs.length) % tabs.length;
    } else if (event.key === "Home") {
      nextIdx = 0;
    } else if (event.key === "End") {
      nextIdx = tabs.length - 1;
    }
    if (nextIdx !== -1) {
      event.preventDefault();
      selectTab(tabs[nextIdx].dataset.path, true);
    }
  });

  editorEl.addEventListener("input", function () {
    if (running) {
      return;
    }
    var entry = findFile(activePath);
    if (!entry) {
      return;
    }
    entry.content = editorEl.value;
    if (totalFileBytesExceed(files, MAX_TOTAL_BYTES)) {
      showFileError("Total file size exceeds 1 MB.");
    } else {
      showFileError("");
    }
    updateGutter();
  });

  editorEl.addEventListener("scroll", function () {
    gutterEl.scrollTop = editorEl.scrollTop;
  });

  addFileBtn.addEventListener("click", function () {
    if (running) {
      return;
    }
    showFileError("");
    addFormEl.hidden = false;
    newNameEl.value = "";
    newNameEl.focus();
  });

  cancelFileBtn.addEventListener("click", function () {
    addFormEl.hidden = true;
    showFileError("");
    addFileBtn.focus();
  });

  addFormEl.addEventListener("submit", function (event) {
    event.preventDefault();
    if (running) {
      return;
    }
    var candidate = newNameEl.value.trim();
    var err = validateFileName(candidate);
    if (err) {
      showFileError(err);
      newNameEl.focus();
      return;
    }
    showFileError("");
    files.push({ path: candidate, content: "" });
    addFormEl.hidden = true;
    activePath = candidate;
    renderTabs();
    editorEl.focus();
  });

  deleteFileBtn.addEventListener("click", function () {
    if (running || files.length <= 1) {
      return;
    }
    var idx = -1;
    for (var i = 0; i < files.length; i += 1) {
      if (files[i].path === activePath) {
        idx = i;
        break;
      }
    }
    if (idx === -1) {
      return;
    }
    files.splice(idx, 1);
    activePath = files[Math.min(idx, files.length - 1)].path;
    showFileError("");
    renderTabs();
  });

  resetBtn.addEventListener("click", function () {
    if (running) {
      return;
    }
    files = buildGeneratedFiles();
    activePath = files.length > 0 ? files[0].path : "";
    showFileError("");
    clearOutputs();
    exitLineEl.textContent = runtimeReady
      ? "Files reset with fresh generated values. Press Run to scan."
      : "Files reset. Press Run to scan them.";
    renderTabs();
  });

  [modeDryEl, modeFixEl, formatEl, replaceWithEl, replacementEl, scanJsonEl].forEach(
    function (control) {
      control.addEventListener("input", updateCommandPreview);
      control.addEventListener("change", updateCommandPreview);
    }
  );

  updateCommandPreview();

  fetch(SAMPLES_URL, { credentials: "same-origin" })
    .then(function (resp) {
      if (!resp.ok) {
        throw new Error("Could not fetch sample files (HTTP " + resp.status + ").");
      }
      return resp.json();
    })
    .then(function (doc) {
      templates = [];
      var seenPaths = Object.create(null);
      var listed = doc && Array.isArray(doc.files) ? doc.files : [];
      for (var i = 0; i < listed.length && templates.length < MAX_FILES; i += 1) {
        var item = listed[i];
        if (
          item &&
          isValidPath(item.path) &&
          !seenPaths[item.path] &&
          typeof item.content === "string"
        ) {
          var nextList = templates.concat([{ path: item.path, content: item.content }]);
          if (!totalFileBytesExceed(nextList, MAX_TOTAL_BYTES)) {
            seenPaths[item.path] = true;
            templates = nextList;
          }
        }
      }
      files = buildGeneratedFiles();
      activePath = files.length > 0 ? files[0].path : "";
      renderTabs();
    })
    .catch(function (err) {
      showFileError(err && err.message ? err.message : "Failed to load sample files.");
    });
})();
