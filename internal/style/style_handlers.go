package style

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"

	"github.com/alecthomas/chroma/v2"
	"github.com/alecthomas/chroma/v2/formatters"
	"github.com/alecthomas/chroma/v2/lexers"
	"github.com/alecthomas/chroma/v2/styles"
	"github.com/charmbracelet/lipgloss"
)

// LgSprintf formats a string according to a pattern and applies a lipgloss style.
func LgSprintf(style lipgloss.Style, pattern string, a ...any) string {
	str := fmt.Sprintf(pattern, a...)
	out := style.Render(str)

	return out
}

// StatusCodeParse returns a color-coded string representation of an HTTP status code.
func StatusCodeParse(sc int) string {
	var status string

	statusString := strconv.Itoa(sc)

	switch {
	case sc >= 200 && sc < 300:
		status = Status2xx.Render(statusString)
	case sc >= 300 && sc < 400:
		status = Status3xx.Render(statusString)
	case sc >= 400 && sc < 500:
		status = Status4xx.Render(statusString)
	case sc >= 500:
		status = Status5xx.Render(statusString)
	default:
		status = Status.Render(statusString)
	}

	return status
}

// BoolStyle returns a color-coded string representation of a boolean value.
//
//nolint:revive
func BoolStyle(b bool) string {
	if b {
		return LgSprintf(BoolTrue, "true")
	}

	return LgSprintf(BoolFalse, "false")
}

// CodeSyntaxHighlight applies syntax highlighting to a code string using the default theme.
func CodeSyntaxHighlight(lang, code string) string {
	out := CodeSyntaxHighlightWithStyle(lang, code, chromaDefStyle)
	return out
}

// CodeSyntaxHighlightWithStyle applies syntax highlighting to a code string using a specified chroma theme.
func CodeSyntaxHighlightWithStyle(lang, code string, chromaStyle string) string {
	st := styles.Get(chromaStyle)
	if st == nil {
		st = styles.Fallback
	}

	fmttr := formatters.TTY16m
	if fmttr == nil {
		fmttr = formatters.Fallback
	}

	lexer := lexers.Get(lang)
	if lexer == nil {
		lexer = lexers.Analyse(code)
	}

	if lexer == nil {
		lexer = lexers.Fallback
	}

	lexer = chroma.Coalesce(lexer)

	iter, err := lexer.Tokenise(nil, code)
	if err != nil {
		return code
	}

	var buf bytes.Buffer
	if err := fmttr.Format(&buf, st, iter); err != nil {
		return code
	}

	out := buf.String()
	if !strings.HasSuffix(out, "\n") {
		out += "\n"
	}

	return out
}
