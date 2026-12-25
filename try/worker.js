/* Web Worker entry point for running Credactor locally in WebAssembly. */
"use strict";

var PYODIDE_VERSION = "__PYODIDE_VERSION__";
var WHEEL_FILENAME = "__WHEEL_FILENAME__";
var EXPECTED_WHEEL_SHA256 = "__WHEEL_SHA256__";
var PYODIDE_INDEX_URL = "/vendor/pyodide/" + PYODIDE_VERSION + "/";
var WHEEL_URL = "/vendor/" + WHEEL_FILENAME;

// Limits. The page enforces the same ones; the worker checks again because
// it is the last step before anything reaches Python.
var MAX_FILES = 50;
var MAX_TOTAL_BYTES = 1048576;
var MAX_UPDATED_BYTES = 2097152;
var MAX_PATH_LENGTH = 100;
var MAX_REPLACEMENT_LENGTH = 100;
var MAX_ARGS = 8;
var MAX_STREAM_CHARS = 262144;
var MAX_DIFF_CHARS = 524288;
var MAX_DIFF_LINES = 4000;
var VALID_PATH_RE = /^[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)?$/;
var SHA256_RE = /^[0-9a-f]{64}$/;
var CONTROL_CHAR_RE = /[\u0000-\u001F\u007F-\u009F]/;
var CUT_SHORT_NOTE = "\n[Output cut short at the playground limit.]\n";
// Pyodide's in-memory file system keeps a folder's entries in a plain
// JavaScript object, so a file named __proto__ (or any other built-in object
// property) corrupts the folder. Those names are refused.
var RESERVED_NAMES = Object.getOwnPropertyNames(Object.prototype);

var pyodide = null;
var initPromise = null;

function isValidRelativePath(relPath) {
  if (
    typeof relPath !== "string" ||
    relPath.length > MAX_PATH_LENGTH ||
    !VALID_PATH_RE.test(relPath)
  ) {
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

function checkFiles(files) {
  if (!Array.isArray(files) || files.length === 0) {
    throw new Error("Provide at least one sample file.");
  }
  if (files.length > MAX_FILES) {
    throw new Error("File limit exceeded (maximum " + MAX_FILES + " files).");
  }

  var encoder = new TextEncoder();
  var seen = Object.create(null);
  var totalBytes = 0;
  var clean = [];

  for (var i = 0; i < files.length; i += 1) {
    var entry = files[i];
    if (!entry || !isValidRelativePath(entry.path)) {
      throw new Error("Invalid file name.");
    }
    if (typeof entry.content !== "string") {
      throw new Error("File contents must be text: " + entry.path);
    }
    if (seen[entry.path]) {
      throw new Error("Duplicate file name: " + entry.path);
    }
    seen[entry.path] = true;
    // Lone surrogates can't be written as UTF-8; show them as U+FFFD instead.
    var text = entry.content.toWellFormed ? entry.content.toWellFormed() : entry.content;
    totalBytes += encoder.encode(text).length;
    if (totalBytes > MAX_TOTAL_BYTES) {
      throw new Error("Total file size exceeds 1 MB.");
    }
    clean.push({ path: entry.path, content: text });
  }

  // A name can't be both a file and a folder, for example "a" and "a/b.py".
  for (var j = 0; j < clean.length; j += 1) {
    var slash = clean[j].path.indexOf("/");
    if (slash !== -1 && seen[clean[j].path.slice(0, slash)]) {
      throw new Error("A file and a folder share the name " + clean[j].path.slice(0, slash) + ".");
    }
  }
  return clean;
}

// Only the options the page offers are accepted, each at most once. Flags that
// read or write other paths (--secure-backup-dir, --from-gitleaks and the
// like) are never passed through, and the scan target is added here.
function checkArgs(args) {
  if (!Array.isArray(args) || args.length > MAX_ARGS) {
    throw new Error("Invalid command arguments.");
  }
  var seen = Object.create(null);
  var replaceWith = "sentinel";
  var hasReplacement = false;

  for (var i = 0; i < args.length; i += 1) {
    var arg = args[i];
    if (typeof arg !== "string") {
      throw new Error("Invalid command arguments.");
    }
    var flag = arg.indexOf("--replacement=") === 0 ? "--replacement" : arg;
    if (seen[flag]) {
      throw new Error("Each option can be given once.");
    }
    seen[flag] = true;

    if (flag === "--dry-run" || flag === "--fix-all" || flag === "--yes" || flag === "--scan-json") {
      continue;
    }
    if (flag === "--format") {
      var fmt = args[i + 1];
      if (fmt !== "json" && fmt !== "sarif") {
        throw new Error("Unsupported --format value.");
      }
      i += 1;
      continue;
    }
    if (flag === "--replace-with") {
      var mode = args[i + 1];
      if (mode !== "env" && mode !== "custom") {
        throw new Error("Unsupported --replace-with value.");
      }
      replaceWith = mode;
      i += 1;
      continue;
    }
    if (flag === "--replacement") {
      var value = arg.slice("--replacement=".length);
      if (!value || value.length > MAX_REPLACEMENT_LENGTH || CONTROL_CHAR_RE.test(value)) {
        throw new Error(
          "--replacement must be 1 to " + MAX_REPLACEMENT_LENGTH + " characters with no control characters."
        );
      }
      hasReplacement = true;
      continue;
    }
    throw new Error("Option not available in the playground: " + arg.slice(0, 40));
  }

  if (!!seen["--dry-run"] === !!seen["--fix-all"]) {
    throw new Error("Choose either --dry-run or --fix-all.");
  }
  if (!!seen["--yes"] !== !!seen["--fix-all"]) {
    throw new Error("--yes goes with --fix-all only.");
  }
  if (hasReplacement !== (replaceWith === "custom")) {
    throw new Error("--replacement goes with --replace-with custom only.");
  }
  return args.slice();
}

async function sha256Hex(buffer) {
  var digest = await crypto.subtle.digest("SHA-256", buffer);
  var bytes = new Uint8Array(digest);
  var hex = "";
  for (var i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

async function initRuntime() {
  if (pyodide) {
    return;
  }
  if (!SHA256_RE.test(EXPECTED_WHEEL_SHA256)) {
    throw new Error("Invalid expected wheel SHA-256 configured in worker.");
  }
  self.postMessage({
    type: "progress",
    stage: "loading-pyodide",
    message: "Loading Python WebAssembly runtime...",
  });
  importScripts(PYODIDE_INDEX_URL + "pyodide.js");
  // loadPyodide never settles when this download breaks off, so fetch it first
  // and report the failure. loadPyodide then reads it from the HTTP cache.
  var wasm = await fetch(PYODIDE_INDEX_URL + "pyodide.asm.wasm", { credentials: "same-origin" });
  if (!wasm.ok) {
    throw new Error("Failed to fetch the Python runtime (HTTP " + wasm.status + ").");
  }
  await wasm.arrayBuffer();
  var runtime = await loadPyodide({ indexURL: PYODIDE_INDEX_URL });
  runtime.setStdin({
    isatty: false,
    stdin: function () {
      return null;
    },
  });

  self.postMessage({
    type: "progress",
    stage: "fetching-wheel",
    message: "Fetching Credactor wheel...",
  });
  var response = await fetch(WHEEL_URL, { credentials: "same-origin" });
  if (!response.ok) {
    throw new Error("Failed to fetch wheel (HTTP " + response.status + ").");
  }
  var wheelBuf = await response.arrayBuffer();

  self.postMessage({
    type: "progress",
    stage: "verifying-hash",
    message: "Verifying wheel SHA-256...",
  });
  var actualSha = await sha256Hex(wheelBuf);
  if (actualSha !== EXPECTED_WHEEL_SHA256) {
    throw new Error(
      "Wheel SHA-256 mismatch: expected " + EXPECTED_WHEEL_SHA256 + ", got " + actualSha
    );
  }

  self.postMessage({
    type: "progress",
    stage: "unpacking-wheel",
    message: "Installing wheel in Python runtime...",
  });
  // Install into site-packages. Without extractDir the wheel lands in the
  // current directory and is only importable through "" on the import path.
  // Pyodide reports it as "//lib/...", so normalise the leading slashes.
  var sitePackages = runtime.runPython("import sysconfig\n'/' + sysconfig.get_path('purelib').lstrip('/')");
  await runtime.unpackArchive(wheelBuf, "wheel", { extractDir: sitePackages });

  // Python puts the current directory ("") first on its import path. Drop it,
  // so no file from the playground can ever be imported as a module.
  runtime.globals.set("_site_packages", sitePackages);
  var metaJson;
  try {
    metaJson = runtime.runPython(
      [
        "import importlib, sys",
        "sys.path[:] = [p for p in sys.path if p not in ('', '.')]",
        "sys.dont_write_bytecode = True",
        "importlib.invalidate_caches()",
        "import json, platform, credactor",
        "if not credactor.__file__.startswith(_site_packages + '/'):",
        "    raise RuntimeError('credactor did not load from site-packages: ' + credactor.__file__)",
        "json.dumps({'credactorVersion': credactor.__version__, 'pythonVersion': platform.python_version()})",
      ].join("\n")
    );
  } finally {
    runtime.globals.delete("_site_packages");
  }
  var meta = JSON.parse(metaJson);
  pyodide = runtime;

  self.postMessage({
    type: "ready",
    credactorVersion: meta.credactorVersion,
    pythonVersion: meta.pythonVersion,
    wheelFilename: WHEEL_FILENAME,
    wheelSha256: actualSha,
  });
}

function makeNullStream() {
  return {
    isatty: false,
    write: function (buf) {
      return buf.length;
    },
  };
}

function makeCappedWriter(parts) {
  var decoder = new TextDecoder("utf-8");
  var state = { chars: 0, cut: false };
  return {
    state: state,
    flush: function () {
      if (!state.cut) {
        parts.push(decoder.decode());
      }
    },
    stream: {
      isatty: false,
      write: function (buf) {
        if (!state.cut) {
          var maxBytes = (MAX_STREAM_CHARS - state.chars) * 4 + 4;
          var slice = buf.length > maxBytes ? buf.subarray(0, maxBytes) : buf;
          var text = decoder.decode(slice, { stream: slice.length === buf.length });
          if (state.chars + text.length > MAX_STREAM_CHARS || slice.length < buf.length) {
            parts.push(text.slice(0, Math.max(MAX_STREAM_CHARS - state.chars, 0)));
            parts.push(CUT_SHORT_NOTE);
            state.cut = true;
          } else {
            parts.push(text);
            state.chars += text.length;
          }
        }
        return buf.length;
      },
    },
  };
}

// Runs in a fresh namespace each time. The files and options arrive as data
// (_files, _args); nothing from the page is ever pasted into this code.
var RUN_CODE = [
  "import difflib, fnmatch, gc, json, os, re, shutil, stat, sys, tomllib",
  "from pathlib import Path",
  "import credactor._log as _clog",
  "import credactor.cli as _cli",
  "",
  "_proj = Path('/project')",
  "",
  "def _check_project_config():",
  "    cfg_path = _proj / '.credactor.toml'",
  "    if not cfg_path.is_file():",
  "        return None",
  "    try:",
  "        with open(cfg_path, 'rb') as fh:",
  "            data = tomllib.load(fh)",
  "    except (OSError, ValueError):",
  "        return None",
  "    except RecursionError:",
  "        return '[ERROR] .credactor.toml is nested too deeply for the browser playground.'",
  "    if 'ingest' in data:",
  "        return '[ERROR] The [ingest] table in .credactor.toml is not available in the browser playground.'",
  "    rep = data.get('replacement')",
  "    if isinstance(rep, str) and (len(rep) == 0 or len(rep) > _max_replacement_len):",
  "        return f'[ERROR] replacement in .credactor.toml must be 1 to {_max_replacement_len} characters in the playground.'",
  "    return None",
  "",
  "def _run():",
  "    for p in sys.path:",
  "        if p in ('', '.') or Path(p).resolve().is_relative_to(_proj):",
  "            raise RuntimeError('The project folder must not be on the import path.')",
  "    _clog.configure(False)",
  "    shutil.rmtree(_proj, ignore_errors=True)",
  "    _proj.mkdir(parents=True)",
  "    before = {}",
  "    order = []",
  "    for item in _files:",
  "        rel = item['path']",
  "        dest = _proj / rel",
  "        if not dest.resolve().is_relative_to(_proj):",
  "            raise RuntimeError('File name points outside the project folder.')",
  "        dest.parent.mkdir(parents=True, exist_ok=True)",
  "        dest.write_text(item['content'], encoding='utf-8')",
  "        before[rel] = item['content']",
  "        order.append(rel)",
  "",
  "    cfg_err = _check_project_config()",
  "    if cfg_err is not None:",
  "        print(cfg_err, file=sys.stderr)",
  "        return json.dumps({'exitCode': 2, 'diffs': [], 'backups': [], 'updatedFiles': []})",
  "",
  "    exit_code = 0",
  "    try:",
  "        _cli.main(list(_args) + [str(_proj)])",
  "    except SystemExit as exc:",
  "        if exc.code is None:",
  "            exit_code = 0",
  "        elif isinstance(exc.code, int):",
  "            exit_code = exc.code",
  "        else:",
  "            exit_code = 1",
  "",
  "    diffs = []",
  "    backups = []",
  "    updated = []",
  "    updated_bytes = 0",
  "    budget = _diff_limit",
  "    changed = set()",
  "    for rel in order:",
  "        cur = _proj / rel",
  "        if cur.is_symlink() or not cur.is_file() or not cur.resolve().is_relative_to(_proj):",
  "            continue",
  "        st_cur = cur.stat()",
  "        updated_bytes += st_cur.st_size",
  "        if updated_bytes > _updated_limit:",
  "            print('[ERROR] Rewritten files exceed the 2 MB playground limit.', file=sys.stderr)",
  "            return json.dumps({'exitCode': 2, 'diffs': [], 'backups': [], 'updatedFiles': []})",
  "        after = cur.read_text(encoding='utf-8', errors='replace')",
  "        updated.append({'path': rel, 'content': after})",
  "        old = before.get(rel, '')",
  "        if after != old:",
  "            changed.add(rel)",
  "            if budget <= 0:",
  "                diffs.append({'path': rel, 'diff': _cut_note})",
  "                continue",
  "            old_lines = old.splitlines(keepends=True)",
  "            after_lines = after.splitlines(keepends=True)",
  "            if len(old_lines) + len(after_lines) > _diff_line_limit or len(old) + len(after) > _diff_limit:",
  "                text = f'--- a/{rel}\\n+++ b/{rel}\\n[File rewritten. The diff is too long to show here.]\\n'",
  "            else:",
  "                text = ''.join(difflib.unified_diff(",
  "                    old_lines,",
  "                    after_lines,",
  "                    fromfile=f'a/{rel}',",
  "                    tofile=f'b/{rel}',",
  "                ))",
  "            if len(text) > budget:",
  "                text = text[:max(budget, 0)] + _cut_note",
  "            budget -= len(text)",
  "            diffs.append({'path': rel, 'diff': text})",
  "",
  "    for root, dirs, names in os.walk(_proj):",
  "        dirs.sort()",
  "        for name in sorted(names):",
  "            if name.endswith('.bak'):",
  "                fp = Path(root) / name",
  "                rel = fp.relative_to(_proj).as_posix()",
  "                if rel in before and rel not in changed and rel[:-4] not in changed:",
  "                    continue",
  "                if fp.is_symlink():",
  "                    continue",
  "                st = fp.lstat()",
  "                if not stat.S_ISREG(st.st_mode):",
  "                    continue",
  "                backups.append({",
  "                    'path': rel,",
  "                    'size': st.st_size,",
  "                    'mode': f'{stat.S_IMODE(st.st_mode):04o}',",
  "                })",
  "    return json.dumps({'exitCode': exit_code, 'diffs': diffs, 'backups': backups, 'updatedFiles': updated})",
  "",
  "# The files and their .bak backups hold the secrets in plain text, so they",
  "# are removed as soon as the result is read, even when the run fails. The",
  "# caches below can hold values from the files too, and the functions keep",
  "# this namespace alive until they are dropped.",
  "try:",
  "    _result = _run()",
  "finally:",
  "    shutil.rmtree(_proj, ignore_errors=True)",
  "    _ing = sys.modules.get('credactor.ingest')",
  "    if _ing is not None and hasattr(_ing, '_read_file_lines'):",
  "        _ing._read_file_lines.cache_clear()",
  "    _clog.configure(False)",
  "    re.purge()",
  "    for _fn in list(vars(fnmatch).values()):",
  "        if hasattr(_fn, 'cache_clear'):",
  "            _fn.cache_clear()",
  "    _files.clear()",
  "    del _run, _check_project_config",
  "    gc.collect()",
  "_result",
].join("\n");

function runCredactor(id, files, args) {
  if (typeof id !== "number" || !isFinite(id) || Math.floor(id) !== id || id < 1) {
    throw new Error("Invalid run identifier.");
  }
  var cleanFiles = checkFiles(files);
  var cleanArgs = checkArgs(args);

  var outParts = [];
  var errParts = [];
  var out = makeCappedWriter(outParts);
  var err = makeCappedWriter(errParts);
  var nullStream = makeNullStream();
  pyodide.setStdout(out.stream);
  pyodide.setStderr(err.stream);

  var namespace = pyodide.toPy({
    _files: cleanFiles,
    _args: cleanArgs,
    _diff_limit: MAX_DIFF_CHARS,
    _diff_line_limit: MAX_DIFF_LINES,
    _updated_limit: MAX_UPDATED_BYTES,
    _max_replacement_len: MAX_REPLACEMENT_LENGTH,
    _cut_note: CUT_SHORT_NOTE,
  });
  var resultJson;
  try {
    resultJson = pyodide.runPython(RUN_CODE, { globals: namespace });
  } catch (pyErr) {
    // Python's state can't be trusted after an unexpected failure, so drop
    // this runtime immediately and ask the page to replace the worker.
    pyodide = null;
    initPromise = null;
    pyErr.fatal = true;
    throw pyErr;
  } finally {
    namespace.destroy();
    if (pyodide) {
      pyodide.setStdout(nullStream);
      pyodide.setStderr(nullStream);
    }
  }

  out.flush();
  err.flush();
  var payload = JSON.parse(resultJson);

  self.postMessage({
    type: "result",
    id: id,
    exitCode: payload.exitCode,
    stdout: outParts.join(""),
    stderr: errParts.join(""),
    diffs: payload.diffs,
    backups: payload.backups,
    updatedFiles: payload.updatedFiles,
  });
}

self.onmessage = async function (event) {
  var msg = event.data || {};
  if (msg.type === "init") {
    try {
      if (!initPromise) {
        initPromise = initRuntime();
      }
      await initPromise;
    } catch (err) {
      initPromise = null;
      pyodide = null;
      self.postMessage({
        type: "error",
        message: err && err.message ? err.message : String(err),
      });
    }
    return;
  }

  if (msg.type === "run") {
    try {
      if (!pyodide) {
        throw new Error("Python runtime is not loaded yet.");
      }
      runCredactor(msg.id, msg.files, msg.args);
    } catch (err) {
      self.postMessage({
        type: "error",
        id: msg.id,
        fatal: !!(err && err.fatal),
        message: err && err.message ? err.message : String(err),
      });
    }
  }
};
