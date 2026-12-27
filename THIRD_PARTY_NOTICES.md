# Third-party notices

OpenClaw Guard bundles the following third-party frontend assets under
`src/openclaw_guard/static/`. They are redistributed unmodified.

## Apache ECharts 6.1.0

- File: `src/openclaw_guard/static/echarts.min.js`
- Upstream: <https://github.com/apache/echarts> (tag `6.1.0`)
- License: Apache License 2.0, <https://www.apache.org/licenses/LICENSE-2.0>
- NOTICE text:

```text
Apache ECharts
Copyright 2017-2026 The Apache Software Foundation

This product includes software developed at
The Apache Software Foundation (https://www.apache.org/).
```

## Tabler 1.8.2

- Files: `src/openclaw_guard/static/tabler.min.css`, `src/openclaw_guard/static/tabler.min.js`
- Upstream: <https://github.com/tabler/tabler> (tag `v1.8.2`)
- License: MIT
- Copyright 2018-2026 The Tabler Authors; Copyright 2018-2026 codecalm.net Paweł Kuna

## Tabler Icons 3.57.0

- Files: `src/openclaw_guard/static/tabler-icons.min.css`,
  `src/openclaw_guard/static/fonts/tabler-icons*.woff2`
- Upstream: <https://github.com/tabler/tabler-icons> (tag `v3.57.0`)
- License: MIT

## openclaw-session-audit (adapted code)

- Upstream: <https://github.com/Sabrimjd/openclaw-session-audit>
  (commit `6a6383236bfb330a09d62d1a65dc3d19af317421`, MIT)
- Adapted in `src/openclaw_guard/sessions.py` (`change_summary`) and
  `src/openclaw_guard/monitor.py`; see `docs/LICENSE.openclaw-session-audit`
  and `docs/复用批阅清单.md`.

The MIT License text applies to Tabler and Tabler Icons:

```text
MIT License

Copyright (c) The Tabler Authors / Paweł Kuna / Tabler Icons contributors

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
```
