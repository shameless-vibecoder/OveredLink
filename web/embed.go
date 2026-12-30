// SPDX-License-Identifier: MIT
package web

import "embed"

//go:embed index.html app.js i18n.js
var Files embed.FS
