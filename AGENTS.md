# holdup

## Testing
- Passing on lua/luajit/lua5.1 is not enough: yay runs this in gopher-lua, which
  fails differently. To test there without installing anything, write a temp
  `$XDG_CONFIG_HOME/yay/init.lua` that sets `_HOLDUP_LIBRARY = true`, `dofile`s
  holdup.lua and calls the functions, then run `XDG_CONFIG_HOME=<tmp> yay --version`.
  Time it on a large repo too (openssl-1.1 is ~300 KB; scanning takes ~0.05s).
- When testing detection with a live LLM, repeat the scan several times. Claude's
  safety filter intermittently refuses real malware (HTTP 200, `stop_reason:
  "refusal"`, empty tool input), so one run proves little.

## gopher-lua gotchas
- `table.concat` on a few thousand items crashes ("registry overflow"): use the
  local `concat`.
- Pattern searches (`find`/`gsub`) in a loop over a big string are very slow, as
  each call seems to copy the whole string. Compare bytes, or use `gsub_bytes`.

## Design rule
- Anything a package's author can influence (size, file types, unreadable files,
  model refusals, unparseable replies) must always block. `on_error = warn` is only
  for the API being unavailable; otherwise authors can use it to skip the scan.
