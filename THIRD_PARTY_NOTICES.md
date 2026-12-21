# Third-Party Notices

This project as a whole is licensed under the GNU General Public License v3.0
(see `LICENSE`). It includes or depends on the third-party components listed
below, which remain under their own licenses. Their copyright and license
notices are reproduced here as those licenses require.

---

## 1. sql.js

- Files: `internal/report/vendor/sql-wasm.js`, `internal/report/vendor/sql-wasm.wasm`
- Use: embedded in the analyzer and written into the generated `report.html`
  (DB Explorer) so the report can query its SQLite database in the browser.
- Project: https://github.com/sql-js/sql.js
- License: MIT

```
MIT license
===========

Copyright (c) 2017 sql.js authors (see AUTHORS)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.



# Some portions of the Makefile taken from:
Copyright 2017 Ryusei Yamaguchi

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software is furnished to do so,
subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.```

## 2. SQLite

- Included in: `internal/report/vendor/sql-wasm.wasm` (SQLite 3.45.2, compiled
  into sql.js) and in `github.com/mattn/go-sqlite3` (bundled SQLite amalgamation).
- Project: https://www.sqlite.org
- License: Public Domain (https://www.sqlite.org/copyright.html)

## 3. Go modules

The Go modules below are not vendored in this repository; `go mod download`
fetches them, and they are compiled into the release binaries. Their license
texts are available in each module's source.

| Module | License |
|---|---|
| github.com/mattn/go-sqlite3 | MIT |
| github.com/wailsapp/wails/v2 | MIT |
| golang.org/x/sys | BSD-3-Clause |
| golang.org/x/term | BSD-3-Clause |
| howett.net/plist | BSD-2-Clause, with parts under BSD-3-Clause (The Go Authors) |

Indirect dependencies are listed in `go.mod` / `go.sum`. Binary releases should
ship a complete notice file for all linked modules, for example generated with
`go-licenses` (https://github.com/google/go-licenses):

```
go-licenses report ./cmd/... > THIRD_PARTY_LICENSES.csv
go-licenses save   ./cmd/... --save_path=third_party_licenses
```
