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

-- Review records must never reach the user's real state directory.
m.state_dir = function() return TMP .. "/state" end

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
local m2_analyze = m2.analyze
-- No records here: every run below must reach the stubbed analyze.
m2.state_dir = function() return nil end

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

-- ---------------------------------------------------------------------------
-- Remembering what was reviewed (through the hook and the CLI, API stubbed)
-- ---------------------------------------------------------------------------
do
  local states = 0
  local function new_state()
    states = states + 1
    local dir = TMP .. "/review-state" .. states
    m2.state_dir = function() return dir end
    return dir
  end

  local function reply(verdict)
    return 200, '{"content":[{"type":"tool_use","input":{"verdict":"' .. verdict
        .. '","summary":"SUMMARY-' .. verdict .. '"}}],"stop_reason":"tool_use"}'
  end

  local cfg_now
  m2.parse_config_file = function() return cfg_now end
  m2.analyze = m2_analyze
  local function reset_cfg() cfg_now = { provider = "claude", api_key = "k", on_error = "abort" } end
  reset_cfg()

  -- Run the hook on dir; each request gets the next of `replies` ("safe" once
  -- they run out). Returns the request bodies and the abort message, if any.
  local function review(dir, replies, pkgbase)
    local bodies = {}
    m2.http_post = function(_, _, body)
      bodies[#bodies + 1] = body
      local next_reply = (replies or {})[#bodies] or "safe"
      if next_reply == "outage" then return 503, "down" end
      if next_reply == "garbage" then return 200, "no verdict here" end
      return reply(next_reply)
    end
    captured.abort_msg = nil
    captured.AURPreInstall({ match = pkgbase or "demo", data = { dir = dir } })
    return bodies, captured.abort_msg
  end

  -- Run the CLI on dir, answering every request with verdict ("safe" if nil).
  -- Returns the request bodies and the exit code.
  local function cli(dir, args, verdict)
    local bodies, exit_code = {}, nil
    local real_exit, real_fetch = os.exit, m2.scan_aur
    os.exit = function(code) exit_code = code; error("__exit__") end
    m2.scan_aur = function() return { files = m2.scan_dir(dir) } end
    m2.http_post = function(_, _, body)
      bodies[#bodies + 1] = body
      return reply(verdict or "safe")
    end
    pcall(m2.main, args)
    os.exit, m2.scan_aur = real_exit, real_fetch
    return bodies, exit_code
  end

  local function commit(dir)
    git(dir, "add -A")
    git(dir, "commit -q --allow-empty -m change")
  end
  local function change(dir, path, content)
    write_file(dir .. "/" .. path, content)
    commit(dir)
  end

  local junk = string.rep("\1\0", 100)
  local function package_repo()
    return make_repo({
      PKGBUILD = "PKGBUILD-BODY\nsource=(a.patch b.patch)",
      ["demo.install"] = "INSTALL-BODY",
      ["a.patch"] = "PATCH-A-V1",
      ["b.patch"] = "PATCH-B-V1",
      ["blob.bin"] = junk .. "BLOB-STRINGS\0\2",
      ["run.sh"] = "RUN-BODY",
    })
  end
  local everything = { "PKGBUILD-BODY", "INSTALL-BODY", "PATCH-A-V1", "PATCH-B-V1", "BLOB-STRINGS", "RUN-BODY" }
  local function has_all(body, markers)
    for _, marker in ipairs(markers) do
      if not has(body, marker) then return false end
    end
    return true
  end

  new_state()
  local dir = package_repo()
  local bodies, aborted = review(dir)
  ok(#bodies == 1 and not aborted and has_all(bodies[1], everything), "first scan sends everything")
  captured.info = nil
  bodies, aborted = review(dir)
  ok(#bodies == 0 and not aborted, "an unchanged package is safe without a request")
  ok(has(captured.info, "SAFE") and has(captured.info, "SUMMARY-safe"),
    "the unchanged verdict quotes the earlier summary")

  change(dir, "a.patch", "PATCH-A-V2")
  bodies, aborted = review(dir)
  ok(#bodies == 1 and not aborted, "a changed package is scanned again")
  ok(has_all(bodies[1], { "PATCH-A-V2", "PKGBUILD-BODY", "INSTALL-BODY" }),
    "the changed file, PKGBUILD and .install are sent")
  ok(not has(bodies[1], "PATCH-B-V1") and not has(bodies[1], "RUN-BODY")
    and not has(bodies[1], "BLOB-STRINGS"), "unchanged contents are not sent")
  ok(has(bodies[1], "b.patch") and has(bodies[1], "run.sh") and has(bodies[1], "blob.bin"),
    "unchanged files are still listed")
  eq(#review(dir), 0, "a partial scan judged safe is recorded")

  change(dir, "new.conf", "NEW-BODY")
  bodies = review(dir)
  ok(#bodies == 1 and has(bodies[1], "NEW-BODY") and not has(bodies[1], "PATCH-B-V1"),
    "a new file is sent")

  os.remove(dir .. "/new.conf")
  commit(dir)
  bodies = review(dir)
  ok(#bodies == 1 and has(bodies[1], "PKGBUILD-BODY"), "a removed file is not treated as identical")
  eq(#review(dir), 0, "the record then describes the current files")

  sh("chmod +x " .. quote(dir .. "/run.sh"))
  commit(dir)
  bodies = review(dir)
  ok(#bodies == 1 and has(bodies[1], "RUN-BODY") and not has(bodies[1], "PATCH-B-V1"),
    "a changed executable bit re-sends the file")

  change(dir, "blob.bin", junk .. "BLOB-STRINGS\0\3")
  bodies = review(dir)
  ok(#bodies == 1 and has(bodies[1], "BLOB-STRINGS"),
    "a change in a binary's unreadable bytes is detected")

  -- The line naming b.patch changes, so how it is used may have changed.
  change(dir, "PKGBUILD", "PKGBUILD-BODY\nsource=(a.patch)\nbash b.patch")
  bodies = review(dir)
  ok(#bodies == 1 and has(bodies[1], "PATCH-B-V1") and not has(bodies[1], "RUN-BODY"),
    "a changed mention re-sends the file")

  change(dir, "new.sh", "source ./run.sh")
  bodies = review(dir)
  ok(#bodies == 1 and has(bodies[1], "RUN-BODY"), "a new mention in another file re-sends the file")

  -- Nothing but a safe verdict is ever recorded.
  for _, verdict in ipairs({ "unsafe", "suspicious", "outage", "garbage" }) do
    new_state()
    local fresh = package_repo()
    local _, first = review(fresh, { verdict })
    local again = review(fresh)
    ok(first ~= nil and #again == 1 and has_all(again[1], everything), verdict .. " is never recorded")

    change(fresh, "a.patch", "PATCH-A-V2")
    review(fresh, { verdict, verdict })
    local after = review(fresh)
    ok(#after == 1 and has(after[1], "PATCH-A-V2")
      and has(after[1], "PATCH-B-V1") == (verdict ~= "outage"),
      verdict .. (verdict == "outage" and " leaves an earlier record in place"
        or " makes the next scan a full one"))
  end

  -- A package that --full finds unsafe must not pass later for being unchanged.
  new_state()
  dir = package_repo()
  review(dir)
  cli(dir, { "--full", "demo" }, "unsafe")
  bodies, aborted = review(dir, { "unsafe" })
  ok(#bodies == 1 and aborted ~= nil, "an unsafe --full scan cancels the earlier safe review")

  -- A different model or prompt means the earlier review doesn't count.
  new_state()
  dir = package_repo()
  review(dir)
  cfg_now.model_id = "another-model"
  bodies = review(dir)
  ok(#bodies == 1 and has_all(bodies[1], everything), "a model change forces a full scan")
  local prompt_before = m2.SYSTEM_PROMPT
  m2.SYSTEM_PROMPT = prompt_before .. " Be stricter."
  bodies = review(dir)
  ok(#bodies == 1 and has_all(bodies[1], everything), "a prompt change forces a full scan")
  m2.SYSTEM_PROMPT = prompt_before
  reset_cfg()

  local state = new_state()
  review(dir)
  for _, garbage in ipairs({ "", "garbage", "holdup-reviewed\0001\0" }) do
    write_file(state .. "/demo.reviewed", garbage)
    captured.warn = nil
    bodies, aborted = review(dir)
    ok(#bodies == 1 and not aborted and has_all(bodies[1], everything) and captured.warn ~= nil,
      "a corrupt record is warned about and forces a full scan")
  end
  local f = assert(io.open(state .. "/demo.reviewed", "rb"))
  local record = f:read("*a")
  f:close()
  write_file(state .. "/demo.reviewed", record:sub(1, -10))
  bodies = review(dir)
  ok(#bodies == 1 and has_all(bodies[1], everything), "a truncated record forces a full scan")
  eq(capture("stat -c %a " .. quote(state)), "700\n", "the state directory is private")

  write_file(TMP .. "/not-a-dir", "")
  m2.state_dir = function() return TMP .. "/not-a-dir/holdup" end
  captured.warn = nil
  bodies, aborted = review(dir)
  ok(#bodies == 1 and not aborted and captured.warn ~= nil, "an unwritable state dir keeps a safe verdict")
  bodies, aborted = review(dir, { "unsafe" })
  ok(#bodies == 1 and aborted ~= nil, "an unwritable state dir keeps an unsafe verdict")

  state = new_state()
  bodies = review(dir, nil, "../escape")
  eq(#review(dir, nil, "../escape"), 1, "no record is kept for an invalid package name")
  eq(capture("test -e " .. quote(state) .. " || echo none"), "none\n", "and nothing is written for it")

  -- A suspicious partial scan is redone once, in full.
  local function partial_repo()
    new_state()
    local repo = package_repo()
    review(repo)
    change(repo, "a.patch", "PATCH-A-V2")
    return repo
  end
  dir = partial_repo()
  bodies, aborted = review(dir, { "suspicious", "safe" })
  ok(#bodies == 2 and not aborted and has_all(bodies[2], { "PATCH-A-V2", "PATCH-B-V1", "RUN-BODY" }),
    "suspicious with files left out is rescanned in full")
  eq(#review(dir), 0, "a safe full rescan is recorded")

  dir = partial_repo()
  bodies, aborted = review(dir, { "suspicious", "suspicious", "safe" })
  ok(#bodies == 2 and aborted and has(aborted, "SUSPICIOUS"), "the full rescan's verdict is final")

  dir = partial_repo()
  bodies, aborted = review(dir, { "suspicious", "unsafe" })
  ok(#bodies == 2 and aborted and has(aborted, "UNSAFE"), "the full rescan can find it unsafe")

  dir = partial_repo()
  cfg_now.on_error = "warn"
  bodies, aborted = review(dir, { "suspicious", "outage" })
  ok(#bodies == 2 and aborted and has(aborted, "SUSPICIOUS"),
    "on_error=warn does not wave through a suspicion whose rescan failed")
  reset_cfg()

  for _, verdict in ipairs({ "unsafe", "garbage" }) do
    dir = partial_repo()
    bodies, aborted = review(dir, { verdict })
    ok(#bodies == 1 and aborted, verdict .. " with files left out is not rescanned")
  end

  -- Odd filenames survive the record.
  new_state()
  dir = make_repo({ PKGBUILD = "x", ["new\nline"] = "ODD-A", ["tab\there"] = "ODD-B",
    ["with space"] = "ODD-C", ["uni\195\169"] = "ODD-D" })
  review(dir)
  eq(#review(dir), 0, "odd filenames round trip through the record")
  change(dir, "tab\there", "ODD-B2")
  bodies = review(dir)
  ok(#bodies == 1 and has(bodies[1], "ODD-B2") and not has(bodies[1], "ODD-A")
    and not has(bodies[1], "ODD-C"), "only the changed odd file is re-sent")

  -- Symlinks and submodules are identified by where they point.
  new_state()
  dir = make_repo({ PKGBUILD = "x" }, function(d) sh("ln -s one " .. quote(d .. "/link")) end)
  review(dir)
  sh("ln -sfn two " .. quote(dir .. "/link"))
  commit(dir)
  eq(#review(dir), 1, "a retargeted symlink is noticed")
  change(dir, "data.txt", "DATA-BODY")
  change(dir, "other.txt", "OTHER-BODY")
  review(dir)
  sh("ln -s data.txt " .. quote(dir .. "/helper"))
  commit(dir)
  bodies = review(dir)
  ok(#bodies == 1 and has(bodies[1], "DATA-BODY") and not has(bodies[1], "OTHER-BODY"),
    "a new symlink to a file re-sends the file")

  -- Too many files to record: scanned in full every time.
  new_state()
  local limit = m2.MAX_RECORDED_FILES
  m2.MAX_RECORDED_FILES = 2
  dir = package_repo()
  review(dir)
  bodies = review(dir)
  ok(#bodies == 1 and has_all(bodies[1], everything), "a package over the file limit is always sent in full")
  m2.MAX_RECORDED_FILES = limit

  -- The same goes for packages that would take too much memory or time to track.
  for _, name in ipairs({ "MAX_RECORDED_BYTES", "MAX_MENTION_COST" }) do
    new_state()
    local real_limit = m2[name]
    m2[name] = 20
    review(dir)
    bodies, aborted = review(dir)
    ok(#bodies == 1 and not aborted and has_all(bodies[1], everything),
      "a package over " .. name .. " is always sent in full")
    m2[name] = real_limit
  end
  do
    new_state()
    local crowded = { PKGBUILD = "x", ["names.txt"] = string.rep("abcdefghijklmnopqrstuvwxyz\n", 15000) }
    for c in ("abcdefghijklmnopqrstuvwxyz"):gmatch(".") do crowded[c] = "x" end
    local started = os.time()
    bodies, aborted = review(make_repo(crowded))
    ok(#bodies == 1 and not aborted and os.time() - started < 20,
      "many files with a short, often mentioned name don't stall the scan")
  end

  if io.open("/dev/full", "rb") then
    -- A full temp filesystem must not give changed files the digest of an empty one.
    -- In a subprocess with a time limit, as reading /dev/full back never ends.
    write_file(TMP .. "/full.lua", [[
      _HOLDUP_LIBRARY = true
      local h = dofile("holdup.lua")
      local make_temp_dir = h.make_temp_dir
      h.make_temp_dir = function()
        local d = assert(make_temp_dir())
        os.execute("ln -s /dev/full " .. d .. "/f1; ln -s /dev/full " .. d .. "/f2")
        return d
      end
      local digests, err = h.hash_strings({ "one", "two" })
      io.write(digests == nil and err ~= nil and "error reported" or "no error")
    ]])
    eq(capture("timeout 10 " .. LUA .. " " .. quote(TMP .. "/full.lua")), "error reported",
      "a full disk is a hashing error")
  end

  -- Failing to hash must neither skip the scan nor change its verdict.
  new_state()
  local real_hash = m2.hash_strings
  review(dir)
  m2.hash_strings = function() return nil, "no sha256sum" end
  bodies, aborted = review(dir, { "unsafe" })
  ok(#bodies == 1 and has_all(bodies[1], everything) and aborted ~= nil,
    "if hashing fails the package is scanned in full")
  m2.hash_strings = real_hash
  bodies, aborted = review(dir, { "unsafe" })
  ok(#bodies == 1 and aborted ~= nil, "an unsafe verdict cancels the earlier review even if hashing failed")

  -- An undeletable record must not keep vouching for the package.
  state = new_state()
  dir = package_repo()
  review(dir)
  sh("chmod 500 " .. quote(state))
  cli(dir, { "--full", "demo" }, "unsafe")
  eq(#review(dir), 1, "an unsafe verdict cancels a record in a read-only directory")
  sh("chmod 700 " .. quote(state))
  review(dir)
  sh("chmod 400 " .. quote(state .. "/demo.reviewed") .. "; chmod 500 " .. quote(state))
  change(dir, "a.patch", "PATCH-A-V2")
  bodies, aborted = review(dir, { "unsafe" })
  ok(aborted and has(aborted, "UNSAFE") and has(aborted, "demo.reviewed"),
    "if a record can't be cancelled at all, the blocking message says so")
  sh("chmod 700 " .. quote(state))

  -- So does a package that can no longer be scanned.
  new_state()
  dir = package_repo()
  review(dir)
  sh("mv " .. quote(dir .. "/run.sh") .. " " .. quote(dir .. "/away"))
  bodies, aborted = review(dir)
  ok(#bodies == 0 and aborted ~= nil, "a package that can't be scanned is blocked")
  sh("mv " .. quote(dir .. "/away") .. " " .. quote(dir .. "/run.sh"))
  bodies = review(dir)
  ok(#bodies == 1 and has_all(bodies[1], everything), "and is scanned in full afterwards")

  -- CLI: --full ignores the record, but still saves one.
  new_state()
  dir = package_repo()
  review(dir)
  local exit_code
  bodies, exit_code = cli(dir, { "demo" })
  ok(#bodies == 0 and exit_code == 0, "the CLI shares the hook's records")
  bodies, exit_code = cli(dir, { "--full", "demo" })
  ok(#bodies == 1 and has_all(bodies[1], everything) and exit_code == 0, "--full sends everything")
  change(dir, "a.patch", "PATCH-A-V2")
  cli(dir, { "--full", "demo" })
  eq(#cli(dir, { "demo" }), 0, "--full records a safe verdict")
  bodies, exit_code = cli(dir, { "--full" })
  eq(exit_code, 2, "--full without a package name is an error")
  bodies, exit_code = cli(dir, { "demo", "--full" })
  ok(#bodies == 1 and exit_code == 0, "--full works after the package name too")
  for _, args in ipairs({ { "demo", "other" }, { "demo", "--ful" }, { "--full", "demo", "other" } }) do
    bodies, exit_code = cli(dir, args)
    ok(#bodies == 0 and exit_code == 2, "unexpected arguments are an error")
  end
end

sh("rm -rf -- " .. quote(TMP))

io.write("\n", checks, " checks, ", failures, " failures\n")
os.exit(failures == 0 and 0 or 1)
