# holdup

## Testing
- Passing on lua/luajit/lua5.1 is not enough: yay runs this in gopher-lua, which
  fails differently. To test there without installing anything, write a temp
  `$XDG_CONFIG_HOME/yay/init.lua` that sets `_HOLDUP_LIBRARY = true`, `dofile`s
  holdup.lua and calls the functions, then run `XDG_CONFIG_HOME=<tmp> yay --version`.
  Time it on a large repo too (openssl-1.1 is ~300 KB; scanning takes ~0.05s).
- A live scan of openssl-1.1 costs ~169K tokens (~$0.85 on Opus 5): use it only
  for offline timing, and small packages (r2modman-bin, ~3.4K tokens) for live
  tests. Unchanged packages are not rescanned without `--full`.
- When testing detection with a live LLM, repeat the scan several times. Claude's
  safety filter intermittently refuses real malware (HTTP 200, `stop_reason:
  "refusal"`, empty tool input), so one run proves little.
- To measure token use, POST the request body without `max_tokens` to
  `/v1/messages/count_tokens`: it's free and exact.
- When changing the scan code, also time hostile packages in gopher-lua: 500 files
  with one-letter names, or one 380 KB line naming them all. Per-file and per-line
  limits multiply, so cap the total work.
- `test_holdup.lua` can't be trusted inside yay: a gopher-lua bug stops closures
  updating a local after an error unwinds, so some exit-code checks fail and the
  summary count is wrong. Use small purpose-written scripts there.

## gopher-lua gotchas
- `table.concat` on a few thousand items crashes ("registry overflow"): use the
  local `concat`.
- Pattern searches (`find`/`gsub`) in a loop over a big string are very slow, as
  each call seems to copy the whole string. Compare bytes, or use `gsub_bytes`.
- `s:find(x, init)` panics if `init` is more than one past the end of `s`. Other
  Luas return nil.

## Claude API
- Requests force a tool call (`tool_choice` of type `tool`), which Opus 5.5/5.6,
  Sonnet 5.5/5.6 and Fable 5.1/5.2 reject with HTTP 400, so every package would be
  blocked. Switch to `auto` with a strict tool, or structured outputs, before
  moving to those models.

## Design rule
- Anything a package's author can influence (size, file types, unreadable files,
  model refusals, unparseable replies) must always block. `on_error = warn` is only
  for the API being unavailable; otherwise authors can use it to skip the scan.
