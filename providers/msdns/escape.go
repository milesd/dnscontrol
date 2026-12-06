package msdns

import "strings"

func escapePS(s string) string {
	return `'` + strings.ReplaceAll(s, `'`, `"`) + `'`
}
