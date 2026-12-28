-- Test harness for holdup.lua. Runs the pure logic and the hook gating without
-- any network access. Run with: lua test_holdup.lua   (any Lua 5.x works)

local failures = 0
local checks = 0

-- The interpreter running these tests, reused to spawn the CLI subprocess tests
-- below so they pass no matter which lua (5.1/5.4/5.5/luajit) is on PATH.
local LUA = arg and arg[-1] or "lua"

local function ok(cond, name)
  checks = checks + 1
  if cond then
    io.write("ok   - ", name, "\n")
  else
    failures = failures + 1
    io.write("FAIL - ", name, "\n")
  end
end

local function eq(got, want, name)
  ok(got == want, name .. " (got " .. tostring(got) .. ", want " .. tostring(want) .. ")")
end

-- Load the module in "library" mode (no CLI, no hook).
_HOLDUP_LIBRARY = true
local m = dofile("holdup.lua")
local real_call_llm = m.call_llm
local real_http_post = m.http_post

-- Shell helpers. Every temp path comes from mktemp so that test runs on several
-- interpreters can go in parallel.
local function capture(cmd)
  local p = assert(io.popen(cmd, "r"))
  local out = p:read("*a")
  p:close()
  return out
end

local TMP = capture("mktemp -d"):gsub("\n$", "")
assert(TMP:sub(1, 1) == "/", "mktemp -d failed")

local quote = m.sh_quote

local function sh(cmd)
  local out = capture("{ " .. cmd .. "; } >/dev/null 2>&1 && echo OK")
  assert(out == "OK\n", "command failed: " .. cmd)
end

local function write_file(path, content)
  local f = assert(io.open(path, "wb"))
  f:write(content)
  f:close()
end

local function git(dir, args)
  sh("git -C " .. quote(dir) .. " -c user.name=test -c user.email=test@example.com "
    .. "-c commit.gpgsign=false -c core.hooksPath=/dev/null " .. args)
end

-- A fresh committed git repo holding `files` (name -> content). `setup(dir)` may
-- add more to the directory before the commit.
local repo_count = 0
local function make_repo(files, setup)
  repo_count = repo_count + 1
  local dir = TMP .. "/repo" .. repo_count
  sh("mkdir " .. quote(dir))
  for name, content in pairs(files) do write_file(dir .. "/" .. name, content) end
  if setup then setup(dir) end
  git(dir, "init -q")
  git(dir, "add -A")
  git(dir, "commit -q --allow-empty -m test")
  return dir
end

-- ---------------------------------------------------------------------------
-- JSON helpers
-- ---------------------------------------------------------------------------
eq(m.json_quote('a"b\\c'), '"a\\"b\\\\c"', "json_quote escapes quote and backslash")
eq(m.json_quote("a\nb\tc"), '"a\\nb\\tc"', "json_quote escapes newline and tab")
eq(m.json_quote("x\1y"), '"x\\u0001y"', "json_quote escapes control char")

local enc = m.json_encode({ model = "claude-opus-5", max_tokens = 1024,
  messages = { { role = "user", content = "hi\n" } } })
ok(enc:find('"model":"claude-opus-5"', 1, true) ~= nil, "json_encode model key")
ok(enc:find('"max_tokens":1024', 1, true) ~= nil, "json_encode number")
ok(enc:find('"role":"user"', 1, true) ~= nil, "json_encode nested object")
ok(enc:find('"content":"hi\\n"', 1, true) ~= nil, "json_encode escapes newline in value")

-- ---------------------------------------------------------------------------
-- extract_json_string (provider envelopes + escaped values)
-- ---------------------------------------------------------------------------
eq(m.extract_json_string('{"verdict":"safe","summary":"ok"}', "verdict"), "safe",
  "extract verdict")
eq(m.extract_json_string('{"verdict":"safe","summary":"ok"}', "summary"), "ok",
  "extract summary")
eq(m.extract_json_string('{"verdict": "unsafe"}', "verdict"), "unsafe",
  "extract with spaces around colon")

local claude_env = [[{"content":[{"type":"text","text":"{\"verdict\":\"unsafe\",\"summary\":\"installs a miner\"}"}],"stop_reason":"end_turn"}]]
eq(m.extract_json_string(claude_env, "text"),
  '{"verdict":"unsafe","summary":"installs a miner"}', "extract Claude text block")

local ds_env = [[{"choices":[{"index":0,"message":{"role":"assistant","content":"{\"verdict\":\"safe\",\"summary\":\"normal\"}"}}]}]]
eq(m.extract_json_string(ds_env, "content"),
  '{"verdict":"safe","summary":"normal"}', "extract DeepSeek content")

eq(m.extract_json_string([[{"summary":"has \"quotes\" and \\ backslash"}]], "summary"),
  [[has "quotes" and \ backslash]], "extract with escaped quotes/backslash")

do
  local bs = string.char(0x5C)  -- backslash, to build the JSON \u escapes
  local json = '{"summary":"' .. bs .. 'ud83d' .. bs .. 'ude00 ok"}'
  eq(m.extract_json_string(json, "summary"),
    "\240\159\152\128 ok", "extract decodes a surrogate pair (emoji)")
end

-- ---------------------------------------------------------------------------
-- Verdict normalization + parsing (fail-closed)
-- ---------------------------------------------------------------------------
eq(m.normalize_verdict("safe"), "safe", "normalize safe")
eq(m.normalize_verdict("unsafe"), "unsafe", "normalize unsafe")
eq(m.normalize_verdict("suspicious"), "suspicious", "normalize suspicious")
eq(m.normalize_verdict("SAFE"), "safe", "normalize case-insensitive")
eq(m.normalize_verdict("  safe  "), "safe", "normalize trims whitespace")
eq(m.normalize_verdict("Malicious"), nil, "normalize rejects synonym (strict enum)")
eq(m.normalize_verdict("clean"), nil, "normalize rejects synonym (strict enum)")
eq(m.normalize_verdict("banana"), nil, "normalize unknown -> nil")
eq(m.normalize_verdict("not safe"), nil, "normalize rejects 'not safe' (fail closed)")
eq(m.normalize_verdict("unclean"), nil, "normalize rejects 'unclean' (fail closed)")
eq(m.normalize_verdict("abnormal"), nil, "normalize rejects 'abnormal' (fail closed)")

local v, s = m.parse_verdict('```json\n{"verdict":"unsafe","summary":"runs a backdoor"}\n```')
eq(v, "unsafe", "parse_verdict fenced JSON")
eq(s, "runs a backdoor", "parse_verdict fenced summary")

v = m.parse_verdict("I think this is fine")
eq(v, "error", "parse_verdict unparseable -> error (fail closed)")

-- ---------------------------------------------------------------------------
-- analyze() with a stubbed call_llm (no network)
-- ---------------------------------------------------------------------------
local function stub_llm(text, err) m.call_llm = function() return text, err end end

local claude_cfg = { provider = "claude", api_key = "k" }
local function one_file(content)
  return { { kind = "text", path = "PKGBUILD", content = content, executable = false } }
end
local some_files = one_file("pkgbuild")

stub_llm('{"verdict":"safe","summary":"normal"}')
local r = m.analyze(claude_cfg, "pkg", some_files)
eq(r.safe, true, "analyze safe -> safe")

stub_llm('{"verdict":"unsafe","summary":"miner"}')
r = m.analyze(claude_cfg, "pkg", some_files)
eq(r.safe, false, "analyze unsafe -> not safe")
eq(r.verdict, "unsafe", "analyze unsafe verdict")

stub_llm('{"verdict":"suspicious","summary":"odd url"}')
r = m.analyze(claude_cfg, "pkg", some_files)
eq(r.safe, false, "analyze suspicious -> fail closed")

stub_llm("garbage with no json")
r = m.analyze(claude_cfg, "pkg", some_files)
eq(r.verdict, "unscannable", "analyze unparseable -> always blocks")

stub_llm('{"content":[{"type":"tool_use","name":"report_verdict","input":{}}],"stop_reason":"refusal"}')
r = m.analyze(claude_cfg, "pkg", some_files)
eq(r.verdict, "unscannable", "analyze refusal -> always blocks")
ok(r.summary:find("refused", 1, true) ~= nil, "a refusal is explained")

stub_llm(nil, "HTTP 401: bad key")
r = m.analyze(claude_cfg, "pkg", some_files)
eq(r.verdict, "error", "analyze API failure -> error")

r = m.analyze({ provider = "claude", api_key = "" }, "pkg", some_files)
eq(r.verdict, "error", "analyze missing key -> error")

-- build_request sanity (no network)
local req = m.build_request({ provider = "claude", api_key = "sk-test" }, "foo", one_file("echo hi"))
ok(req.url == "https://api.anthropic.com/v1/messages", "claude url")
ok(req.body:find('"model":"claude-opus-5"', 1, true) ~= nil, "claude default model opus-5")
ok(req.body:find("echo hi", 1, true) ~= nil, "claude body contains pkgbuild")
local header_has_key = false
for _, h in ipairs(req.headers) do
  if h:find("sk-test", 1, true) then header_has_key = true end
end
ok(header_has_key, "claude headers carry the api key (not the body)")
local dreq = m.build_request({ provider = "deepseek", api_key = "ds" }, "foo", one_file("echo hi"))
ok(dreq.url == "https://api.deepseek.com/chat/completions", "deepseek url")
ok(dreq.body:find('"deepseek-chat"', 1, true) ~= nil, "deepseek default model")
-- Structured-output request fields (tool use / function calling enforce the enum).
ok(req.body:find('"tools"', 1, true) ~= nil, "claude request carries tools")
ok(req.body:find('"tool_choice"', 1, true) ~= nil, "claude request forces the tool")
ok(req.body:find('"enum":["safe","suspicious","unsafe"]', 1, true) ~= nil, "claude schema has verdict enum")
ok(dreq.body:find('"tools"', 1, true) ~= nil, "deepseek request carries tools")
ok(dreq.body:find('"parameters"', 1, true) ~= nil, "deepseek request carries function parameters")
ok(dreq.body:find('"enum":["safe","suspicious","unsafe"]', 1, true) ~= nil, "deepseek schema has verdict enum")

-- ---------------------------------------------------------------------------
-- Structured-output response extraction (call_llm -> analyze wiring)
-- ---------------------------------------------------------------------------
m.call_llm = real_call_llm
m.http_post = function()
  return 200, '{"content":[{"type":"tool_use","name":"report_verdict","input":{"verdict":"unsafe","summary":"miner"}}],"stop_reason":"tool_use"}'
end
do
  local r = m.analyze(claude_cfg, "p", some_files)
  eq(r.verdict, "unsafe", "claude tool_use parsed by analyze")
  eq(r.safe, false, "claude tool_use unsafe -> not safe")
end
m.http_post = function()
  return 200, [[{"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"report_verdict","arguments":"{\"verdict\":\"safe\",\"summary\":\"normal\"}"}}]},"finish_reason":"tool_calls"}]}]]
end
do
  local r = m.analyze({ provider = "deepseek", api_key = "k" }, "p", some_files)
  eq(r.verdict, "safe", "deepseek function-call parsed by analyze")
  eq(r.safe, true, "deepseek function-call safe -> safe")
end
m.http_post = real_http_post

-- ---------------------------------------------------------------------------
-- Config file read/write
-- ---------------------------------------------------------------------------
local tmpcfg = TMP .. "/holdup_test.conf"
m.write_config(tmpcfg, { provider = "deepseek", api_key = "abc", on_error = "warn" })
local cfg = m.parse_config_file(tmpcfg)
eq(cfg.provider, "deepseek", "config round-trip provider")
eq(cfg.api_key, "abc", "config round-trip key")
eq(cfg.on_error, "warn", "config round-trip on_error")
os.remove(tmpcfg)

-- Inline # comments are stripped from values, and provider/on_error are
-- lowercased, so the README's documented format works and a capitalized
-- provider still routes to the right endpoint.
do
  write_file(TMP .. "/cfg2.conf", "provider = DeepSeek  # claude | deepseek\n"
    .. "api_key = sk-test  # your API key\n"
    .. "on_error = Warn\n")
  local c2 = m.parse_config_file(TMP .. "/cfg2.conf")
  eq(c2.provider, "deepseek", "parse_config lowercases provider")
  eq(c2.api_key, "sk-test", "parse_config strips inline # comment")
  eq(c2.on_error, "warn", "parse_config lowercases on_error")
  os.remove(TMP .. "/cfg2.conf")
end

-- Shebang stripping (the installed module must not carry a `#!` line, since
-- gopher-lua does not skip it).
eq(m.strip_shebang("#!/usr/bin/env lua5.1\n-- hi\nprint(1)\n"), "-- hi\nprint(1)\n",
  "strip_shebang removes shebang line")
eq(m.strip_shebang("-- no shebang\nprint(1)\n"), "-- no shebang\nprint(1)\n",
  "strip_shebang no-op without shebang")

-- ---------------------------------------------------------------------------
-- Standalone CLI
-- ---------------------------------------------------------------------------
-- run_test mirrors the hook's on_error handling: an "error" verdict proceeds
-- (exit 0) when on_error=warn, and blocks (exit 1) otherwise.
do
  local real_exit, real_fetch, real_analyze, real_parse =
    os.exit, m.scan_aur, m.analyze, m.parse_config_file
  local exit_code
  -- os.exit is terminal in real use; throw so run_test stops at the first exit.
  os.exit = function(code) exit_code = code; error("__exit__") end
  m.parse_config_file = function() return { provider = "claude", api_key = "k", on_error = "warn" } end
  m.scan_aur = function() return { files = some_files } end
  m.analyze = function() return { safe = false, verdict = "error", summary = "HTTP 500" } end
  pcall(m.run_test, "pkg")
  eq(exit_code, 0, "run_test proceeds on error with on_error=warn")

  m.parse_config_file = function() return { provider = "claude", api_key = "k", on_error = "abort" } end
  pcall(m.run_test, "pkg")
  eq(exit_code, 1, "run_test blocks on error with on_error=abort")

  m.scan_aur = function() return { error = "too large" } end
  m.analyze = function() return { safe = true, verdict = "safe", summary = "clean" } end
  pcall(m.run_test, "pkg")
  eq(exit_code, 1, "run_test blocks a package it could not scan")

  m.parse_config_file = function() return { provider = "claude", api_key = "k", on_error = "warn" } end
  pcall(m.run_test, "pkg")
  eq(exit_code, 1, "run_test blocks an unscannable package even with on_error=warn")

  m.scan_aur = function() return nil, "clone failed" end
  pcall(m.run_test, "pkg")
  eq(exit_code, 2, "run_test reports a failed fetch")

  os.exit, m.scan_aur, m.analyze, m.parse_config_file =
    real_exit, real_fetch, real_analyze, real_parse
end

-- ---------------------------------------------------------------------------
-- Scanning a package repo
-- ---------------------------------------------------------------------------
m.http_post = real_http_post
m.call_llm = real_call_llm

local function has(haystack, needle) return haystack:find(needle, 1, true) ~= nil end

-- What would be sent to the LLM for the repo at dir.
local function prompt_for(dir)
  local files, err = m.scan_dir(dir)
  assert(files, err)
  return m.build_user_prompt("pkg", files), files
end

local function entry(files, path)
  for _, f in ipairs(files or {}) do
    if f.path == path then return f end
  end
end

do
  local dir = make_repo({
    PKGBUILD = "pkgname=demo # PKGBUILD-MARKER",
    ["demo.install"] = "post_install() { INSTALL-MARKER; }",
    ["helper.sh"] = "HELPER-MARKER",
    empty = "",
  }, function(d) sh("chmod +x " .. quote(d .. "/helper.sh")) end)
  write_file(dir .. "/downloaded.tar", "UNTRACKED-MARKER")

  local prompt, files = prompt_for(dir)
  eq(#files, 4, "scan lists exactly the tracked files")
  eq(entry(files, "helper.sh").executable, true, "scan reports the executable bit")
  eq(entry(files, "PKGBUILD").executable, false, "scan reports non-executable files")
  eq(entry(files, "empty").content, "", "scan keeps empty files")
  local body = m.build_request(claude_cfg, "demo", files).body
  ok(has(body, "INSTALL-MARKER"), ".install contents reach the request")
  ok(has(body, "HELPER-MARKER"), "helper script contents reach the request")
  ok(not has(body, "UNTRACKED-MARKER") and not has(body, "downloaded.tar"),
    "untracked files do not reach the request")
  ok(prompt:find("PKGBUILD-MARKER", 1, true) < prompt:find("INSTALL-MARKER", 1, true)
    and prompt:find("INSTALL-MARKER", 1, true) < prompt:find("HELPER-MARKER", 1, true),
    "PKGBUILD comes first, then .install files, then the rest")
end

do
  local secret = TMP .. "/secret_key"
  write_file(secret, "TOP-SECRET-KEY-MATERIAL")
  local dir = make_repo({ PKGBUILD = "x" }, function(d)
    sh("ln -s " .. quote(secret) .. " " .. quote(d .. "/innocent"))
  end)
  local prompt, files = prompt_for(dir)
  ok(not has(prompt, "TOP-SECRET-KEY-MATERIAL"), "symlinked secret never leaks")
  eq(entry(files, "innocent").target, secret, "symlink is reported with its target")
  ok(has(prompt, "innocent"), "symlink is mentioned in the prompt")

  -- A regular file swapped for a symlink after checkout must not be followed.
  dir = make_repo({ PKGBUILD = "x", ["a.sh"] = "a" })
  sh("ln -sf " .. quote(secret) .. " " .. quote(dir .. "/a.sh"))
  local got, err = m.scan_dir(dir)
  ok(got == nil and has(err, "a.sh"), "file replaced by a symlink is an error")

  -- Same for a directory swapped for a symlink.
  dir = make_repo({ PKGBUILD = "x" }, function(d)
    sh("mkdir " .. quote(d .. "/sub"))
    write_file(d .. "/sub/secret_key", "a")
  end)
  sh("rm -rf " .. quote(dir .. "/sub") .. " && ln -s " .. quote(TMP) .. " " .. quote(dir .. "/sub"))
  got, err = m.scan_dir(dir)
  ok(got == nil and has(err, "sub/secret_key"), "symlinked parent directory is an error")

  dir = make_repo({ PKGBUILD = "x", gone = "g" })
  os.remove(dir .. "/gone")
  got, err = m.scan_dir(dir)
  ok(got == nil and has(err, "gone") and has(err, dir), "missing tracked file is an error naming it")
end

do
  local dir = make_repo({ PKGBUILD = "x", ["blob.bin"] = string.rep("\1\0", 500) .. "BINARY-MARKER\0\2" })
  local prompt, files = prompt_for(dir)
  eq(entry(files, "blob.bin").kind, "binary", "binary file is recognised")
  ok(has(prompt, "BINARY-MARKER"), "readable text inside a binary is shown")
  ok(#prompt < 1000, "the rest of a binary is not sent")
  ok(has(prompt, "blob.bin"), "binary file is mentioned")

  -- A few NULs must not hide an otherwise readable file from the scan.
  local sneaky = make_repo({ PKGBUILD = "x",
    ["fix.patch"] = "+ordinary patch line\n+HIDDEN-PAYLOAD here\n\0",
    ["padded.tar"] = "PADDED-PAYLOAD and more text\n" .. string.rep("\0", 5000) .. "TAIL-PAYLOAD\n" })
  local sneaky_prompt = prompt_for(sneaky)
  ok(has(sneaky_prompt, "HIDDEN-PAYLOAD"), "one NUL does not hide a text file")
  ok(has(sneaky_prompt, "PADDED-PAYLOAD") and has(sneaky_prompt, "TAIL-PAYLOAD"),
    "NUL padding does not hide the text around it")
  ok(not sneaky_prompt:find("\0", 1, true), "no raw NUL reaches the prompt")
  eq(entry(files, "blob.bin").size, 1015, "binary file size is reported")
  ok(has(table.concat(m.describe_files(files), "\n"), "blob.bin"),
    "files not shown in full are described")
end

-- Junk bytes must not hide code that still runs.
do
  local junk = string.rep("x\0y\1", 200)
  local prompt = prompt_for(make_repo({ PKGBUILD = "x", tiny = "rm -rf ~\0\n",
    ["a.install"] = "post_install() { INSTALL-PAYLOAD; }\nreturn 0\n" .. junk,
    helper = "HELPER-PAYLOAD | sh\nexit\n" .. junk,
    split = "S\0P\0L\0I\0T\0-PAYLOAD\nexit\n" .. junk }))
  ok(has(prompt, "rm -rf ~"), "a NUL does not hide a tiny script")
  ok(has(prompt, "post_install() { INSTALL-PAYLOAD; }"), "junk does not hide an .install scriptlet")
  ok(has(prompt, "HELPER-PAYLOAD | sh"), "junk does not hide a helper script")
  ok(has(prompt, "SPLIT-PAYLOAD"), "interleaved NULs do not hide text in a binary")
end

-- The scan does not depend on where yay was started, and a package can live in a
-- subdirectory of a larger repo.
do
  local dir = make_repo({ PKGBUILD = "outer", ["a.install"] = "y" }, function(d)
    sh("mkdir " .. quote(d .. "/sub") .. " " .. quote(d .. "/src"))
    write_file(d .. "/sub/PKGBUILD", "inner")
  end)
  local function count_from(cwd, target)
    write_file(TMP .. "/count.lua", '_HOLDUP_LIBRARY = true\n'
      .. 'local m = dofile(arg[1])\nlocal files, err = m.scan_dir(arg[2])\n'
      .. 'io.write(files and #files or err)\n')
    local here = capture("pwd"):gsub("\n$", "")
    return capture("cd " .. quote(cwd) .. " && " .. LUA .. " " .. quote(TMP .. "/count.lua")
      .. " " .. quote(here .. "/holdup.lua") .. " " .. quote(target))
  end
  eq(count_from(dir .. "/sub", dir), "3", "scan from a tracked subdirectory misses nothing")
  eq(count_from(dir .. "/src", dir), "3", "scan from an untracked subdirectory misses nothing")
  eq(count_from(dir .. "/src", ".."), "3", "a relative package directory works")
  local files = m.scan_dir(dir .. "/sub")
  ok(files and #files == 1 and files[1].content == "inner", "package in a subdirectory is scanned")
end

do
  local dir = make_repo({ PKGBUILD = "x" }, function(d)
    git(d, "init -q")
    git(d, "update-index --add --cacheinfo 160000,"
      .. string.rep("a", 40) .. ",vendored")
    sh("mkdir " .. quote(d .. "/vendored"))
  end)
  local _, files = prompt_for(dir)
  eq(entry(files, "vendored").kind, "submodule", "submodule is listed")
end

do
  local odd = { "with space", "it's \"quoted\"", "new\nline", "-dash", "$(touch pwned)",
    "back\\slash", "uni\195\169" }
  local contents = { PKGBUILD = "x" }
  for i, name in ipairs(odd) do contents[name] = "ODD" .. i .. "-MARKER" end
  local dir = make_repo(contents)
  local prompt, files = prompt_for(dir)
  eq(#files, #odd + 1, "odd filenames are all listed")
  local all = true
  for i, name in ipairs(odd) do
    local f = entry(files, name)
    all = all and f ~= nil and f.content == "ODD" .. i .. "-MARKER" and has(prompt, f.content)
  end
  ok(all, "odd filenames are read correctly")
  ok(not has(prompt, "new\nline"), "a newline in a filename does not start a new line")
  eq(io.open(dir .. "/pwned"), nil, "filenames are never run by a shell")

  -- The package directory itself may need quoting too.
  local moved = TMP .. "/dir with 'quote' $x"
  sh("mv " .. quote(dir) .. " " .. quote(moved))
  ok(m.scan_dir(moved) ~= nil, "odd directory name works")
end

do
  local function tokens(prompt)
    local found = {}
    for t in prompt:gmatch(string.rep("%x", 32)) do found[t] = true end
    return found
  end
  local dir = make_repo({ PKGBUILD = "x" })
  local first, second = tokens(prompt_for(dir)), tokens(prompt_for(dir))
  local real = next(first)
  ok(real ~= nil and next(second) ~= nil and not second[real], "boundary token differs per scan")

  -- A file that copies a previous scan's prompt cannot forge the new boundary.
  local forged = prompt_for(dir)
  write_file(dir .. "/forge.txt", forged)
  git(dir, "add forge.txt")
  local prompt = prompt_for(dir)
  local fresh
  for t in pairs(tokens(prompt)) do
    if not tokens(forged)[t] then fresh = t end
  end
  ok(fresh ~= nil and not has(forged, fresh), "file contents cannot forge the boundary")
end

do
  local valid = "\195\169 \226\128\153 \240\159\152\128 \194\133"
  eq(m.sanitize_utf8(valid), valid, "valid UTF-8 is unchanged")
  eq(m.sanitize_utf8("a\255b"), "a\\xFFb", "lone invalid byte is made visible")
  eq(m.sanitize_utf8("\192\175"), "\\xC0\\xAF", "overlong encoding is rejected")
  eq(m.sanitize_utf8("\237\160\128"), "\\xED\\xA0\\x80", "surrogate is rejected")
  eq(m.sanitize_utf8("\244\144\128\128"), "\\xF4\\x90\\x80\\x80", "too-large code point is rejected")
  eq(m.sanitize_utf8("x\226\128"), "x\\xE2\\x80", "truncated sequence is rejected")
  eq(m.sanitize_utf8("\195\195\169"), "\\xC3\195\169", "valid sequence after a bad byte survives")

  local prompt = prompt_for(make_repo({ PKGBUILD = "caf\233 \195\169" }))
  ok(has(prompt, "caf\\xE9 \195\169") and m.sanitize_utf8(prompt) == prompt,
    "a latin-1 file yields a valid UTF-8 prompt")

  local long = string.rep('a"\\\n\195\169', 1000)
  ok(m.extract_json_string('{"k":' .. m.json_quote(long) .. "}", "k") == long,
    "long strings survive JSON quoting")
end

-- What analyze reports for various API responses.
do
  local key = { provider = "claude", api_key = "k" }
  local files = { { kind = "text", path = "PKGBUILD", content = "x", executable = false } }
  local function verdict_for(code, body)
    m.http_post = function() return code, body end
    local res = m.analyze(key, "pkg", files)
    m.http_post = real_http_post
    return res
  end
  eq(verdict_for(503, "down").verdict, "error", "an API outage is an error")
  eq(verdict_for(nil, "timeout").verdict, "error", "a network failure is an error")
  for _, code in ipairs({ 400, 413 }) do
    local res = verdict_for(code, "prompt is too long")
    ok(res.verdict == "unscannable" and not res.safe, "HTTP " .. code .. " blocks the package")
  end
  local summary = verdict_for(200, '{"verdict":"safe","summary":"a\\u001b[2Kb\\u009b2Kc\\u202ed\\ne"}').summary
  ok(not summary:find("%c") and not has(summary, "\194\155") and not has(summary, "\226\128\174"),
    "the summary cannot send control or reordering characters to the terminal")
end

do
  local dir = make_repo({ PKGBUILD = "x" }, function(d)
    sh("ln -s x " .. quote(d .. "/n\194\1552K\226\128\174caf\195\169"))
  end)
  local _, files = prompt_for(dir)
  local text = table.concat(m.describe_files(files), "\n")
  ok(not has(text, "\194\155") and not has(text, "\226\128\174") and has(text, "caf\195\169"),
    "filenames cannot send C1 controls or reordering characters to the terminal")
end

-- Error cases, shared with the hook tests below.
local bad_dirs = {
  { name = "missing PKGBUILD", dir = make_repo({ README = "hi" }) },
  { name = "empty repo", dir = make_repo({}) },
  { name = "symlinked PKGBUILD", dir = make_repo({ other = "x" }, function(d)
    sh("ln -s other " .. quote(d .. "/PKGBUILD"))
  end) },
  { name = "package oversized once escaped",
    dir = make_repo({ PKGBUILD = "x", big = string.rep("\255", m.MAX_TEXT_BYTES / 2) }) },
  { name = "non-git dir", dir = TMP .. "/plain" },
  { name = "nonexistent dir", dir = TMP .. "/nope" },
  { name = "oversized package",
    dir = make_repo({ PKGBUILD = "x", big = string.rep("a", m.MAX_TEXT_BYTES) }) },
}
sh("mkdir " .. quote(TMP .. "/plain") .. " && touch " .. quote(TMP .. "/plain/PKGBUILD"))
for _, case in ipairs(bad_dirs) do
  local files, err = m.scan_dir(case.dir)
  ok(files == nil and has(err or "", case.dir), case.name .. " is an error naming the directory")
end
ok(m.scan_dir(nil) == nil, "no directory is an error")
ok(m.scan_dir(make_repo({ PKGBUILD = string.rep("a", m.MAX_TEXT_BYTES) })) ~= nil,
  "a package exactly at the size limit is scanned")

-- ---------------------------------------------------------------------------
-- Cloning a package (from a local repo; no network)
-- ---------------------------------------------------------------------------
do
  local real_make = m.make_temp_dir
  local made
  m.make_temp_dir = function()
    made = real_make()
    return made
  end
  local function exists(path) return capture("test -e " .. quote(path) .. " && echo yes") ~= "" end

  local scan = m.scan_remote("file://" .. make_repo({ PKGBUILD = "x", ["a.install"] = "y" }))
  ok(scan and scan.files and #scan.files == 2, "clone and scan finds the files")
  ok(made and not exists(made), "temp dir is removed after a scan")

  made = nil
  local got, err = m.scan_remote("file://" .. TMP .. "/no-such-repo")
  ok(got == nil and has(err, "no-such-repo") and has(err, "fatal"),
    "failed clone reports git's error")
  ok(made and not exists(made), "temp dir is removed after a failed clone")

  made = nil
  got, err = m.scan_remote("file://" .. make_repo({}))
  ok(got == nil and has(err, "exist"), "empty repo asks whether the package exists")
  ok(made and not exists(made), "temp dir is removed for an empty repo")

  made = nil
  scan = m.scan_remote("file://" .. make_repo({ PKGBUILD = string.rep("a", m.MAX_TEXT_BYTES + 1) }))
  ok(scan and scan.error and not scan.files, "oversized clone is a scan error")
  ok(made and not exists(made), "temp dir is removed after a scan error")

  made = nil
  local completed = pcall(m.with_temp_dir, function() error("boom") end)
  ok(not completed and made and not exists(made), "temp dir is removed when an error is raised")
  m.make_temp_dir = real_make
end

-- The CLI entry gate: running the script with arguments must reach M.main.
do
  local p = io.popen(LUA .. " holdup.lua -h 2>&1")
  local help = p:read("*a")
  p:close()
  ok(help:find("Usage", 1, true) ~= nil, "CLI -h prints usage")

  p = io.popen(LUA .. " holdup.lua -v 2>&1")
  local ver = p:read("*a")
  p:close()
  ok(ver:find("0.1.0", 1, true) ~= nil, "CLI -v prints version")
end

-- ---------------------------------------------------------------------------
-- run_install reuses an existing config as defaults
-- ---------------------------------------------------------------------------
do
  local real_dir, real_prompt, real_secret, real_copy, real_write =
    m.config_dir, m.prompt, m.prompt_secret, m.copy_self, m.write_config

  -- Scenario 1: empty input reuses provider, key, and hand-edited overrides.
  local tmp = TMP .. "/install"
  local function write_conf(lines)
    os.execute("rm -rf " .. tmp)
    os.execute("mkdir -p " .. tmp .. "/yay")
    local f = io.open(tmp .. "/yay/holdup.conf", "w")
    f:write(lines)
    f:close()
  end

  m.config_dir = function() return tmp .. "/yay" end
  m.copy_self = function() return true end
  local written
  m.write_config = function(path, cfg) written = { path = path, cfg = cfg } end

  write_conf("provider=deepseek\napi_key=oldkey\non_error=warn\nmodel_id=my-model\n")
  m.prompt = function() return "" end
  m.prompt_secret = function() return "" end
  m.run_install()

  eq(written.cfg.provider, "deepseek", "re-run keeps existing provider default")
  eq(written.cfg.api_key, "oldkey", "re-run reuses existing API key on empty input")
  eq(written.cfg.on_error, "warn", "re-run preserves on_error override")
  eq(written.cfg.model_id, "my-model", "re-run preserves model_id override")
  eq(written.path, tmp .. "/yay/holdup.conf", "re-run writes to the config path")

  -- Scenario 2: typing new values overrides provider/key but keeps overrides.
  write_conf("provider=claude\napi_key=oldkey\non_error=abort\n")
  m.prompt = function() return "2" end
  m.prompt_secret = function() return "newkey" end
  written = nil
  m.run_install()
  eq(written.cfg.provider, "deepseek", "re-run lets you change provider")
  eq(written.cfg.api_key, "newkey", "re-run lets you change key")
  eq(written.cfg.on_error, "abort", "re-run keeps on_error when unchanged")

  m.config_dir, m.prompt, m.prompt_secret, m.copy_self, m.write_config =
    real_dir, real_prompt, real_secret, real_copy, real_write
  os.execute("rm -rf " .. tmp)
end

-- ---------------------------------------------------------------------------
-- Hook gating with a fake yay global
-- ---------------------------------------------------------------------------
local captured = {}
yay = {
  create_autocmd = function(event, opts)
    captured[event] = opts.callback
  end,
  log = {
    info = function(msg) captured.info = msg end,
    warn = function(msg) captured.warn = msg end,
    error = function(msg) captured.error = msg end,
  },
  abort = function(msg) captured.abort_msg = msg end,
}
local m2 = dofile("holdup.lua")  -- registers the hook, returns its module table

ok(captured.info ~= nil and captured.info:find("holdup", 1, true) ~= nil,
  "register_hook logs that it was called on load")

local good_dir = make_repo({ PKGBUILD = "# fake" })
local function run_hook(dir)
  captured.abort_msg = nil
  captured.AURPreInstall({
    match = "evil-pkg",
    data = { dir = dir or good_dir },
  })
  return captured.abort_msg
end

-- not configured -> abort
m2.parse_config_file = function() return nil end
local aborted = run_hook()
ok(aborted ~= nil and aborted:find("not configured", 1, true) ~= nil, "hook aborts when not configured")

-- safe -> no abort
m2.parse_config_file = function() return { provider = "claude", api_key = "k" } end
m2.analyze = function() return { safe = true, verdict = "safe", summary = "clean" } end
eq(run_hook(), nil, "hook does not abort on safe")

-- unsafe -> abort with verdict in message
m2.analyze = function() return { safe = false, verdict = "unsafe", summary = "miner" } end
aborted = run_hook()
ok(aborted ~= nil and aborted:find("UNSAFE", 1, true) ~= nil, "hook aborts on unsafe")

-- suspicious -> abort (fail closed)
m2.analyze = function() return { safe = false, verdict = "suspicious", summary = "odd" } end
aborted = run_hook()
ok(aborted ~= nil and aborted:find("SUSPICIOUS", 1, true) ~= nil, "hook aborts on suspicious")

-- API error with on_error=warn -> proceed (no abort)
m2.parse_config_file = function() return { provider = "claude", api_key = "k", on_error = "warn" } end
m2.analyze = function() return { safe = false, verdict = "error", summary = "HTTP 500" } end
eq(run_hook(), nil, "hook proceeds on error when on_error=warn")

-- API error with on_error=abort (default) -> abort
m2.parse_config_file = function() return { provider = "claude", api_key = "k", on_error = "abort" } end
aborted = run_hook()
ok(aborted ~= nil and aborted:find("COULD NOT VERIFY", 1, true) ~= nil, "hook aborts on error by default")

-- A package that cannot be scanned is always blocked: its author controls that, so
-- on_error=warn must not let it through.
m2.analyze = function() return { safe = true, verdict = "safe", summary = "clean" } end
for _, case in ipairs(bad_dirs) do
  for _, on_error in ipairs({ "abort", "warn" }) do
    m2.parse_config_file = function()
      return { provider = "claude", api_key = "k", on_error = on_error }
    end
    ok(run_hook(case.dir) ~= nil, "hook aborts with on_error=" .. on_error .. " on " .. case.name)
  end
end

sh("rm -rf -- " .. quote(TMP))

io.write("\n", checks, " checks, ", failures, " failures\n")
os.exit(failures == 0 and 0 or 1)
