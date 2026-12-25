Third-party code used by the 3.0 interface, copied from the npm packages.

| File | Package | Change |
|---|---|---|
| `preact.js` | preact 10.29.8, `dist/preact.module.js` | source map comment removed |
| `hooks.js` | preact 10.29.8, `hooks/dist/hooks.module.js` | source map comment removed; imports `./preact.js` |
| `htm.js` | htm 3.1.1, `dist/htm.module.js` | source map comment removed |

The SHA-256 of each file is checked by a test in `web_next.rs`. To update one,
replace the file, make the change above and update the hash.
