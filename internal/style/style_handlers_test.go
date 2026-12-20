package style

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLgSprintf(t *testing.T) {
	tests := []string{
		"a string",
	}
	for _, tc := range tests {
		tt := tc
		t.Run(tt, func(t *testing.T) {
			t.Parallel()

			simple := LgSprintf(Status, "%s", tt)
			require.Equal(t, tt, simple)

			pattern := LgSprintf(Status, "%s - lorem ipsum", tt)
			require.Equal(t, tt+" - lorem ipsum", pattern)
		})
	}
}

func TestStatusCodeParse(t *testing.T) {
	tests := []struct {
		statusInt    int
		statusString string
	}{
		{0, "0"},
		{200, "200"},
		{300, "300"},
		{400, "400"},
		{500, "500"},
	}
	for _, tc := range tests {
		tt := tc
		t.Run(tt.statusString, func(t *testing.T) {
			t.Parallel()

			s := StatusCodeParse(tt.statusInt)
			require.Equal(t, tt.statusString, s)
		})
	}
}

func TestBoolStyle(t *testing.T) {
	tests := []struct {
		statusBool   bool
		statusString string
	}{
		{true, "true"},
		{false, "false"},
	}
	for _, tc := range tests {
		tt := tc
		t.Run(tt.statusString, func(t *testing.T) {
			t.Parallel()

			s := BoolStyle(tt.statusBool)
			require.Equal(t, tt.statusString, s)
		})
	}
}

func TestCodeSyntaxHighlight(t *testing.T) {
	tests := []struct {
		lang   string
		code   string
		expect []string
	}{
		{
			lang: "html",
			code: `
				<html>
				  <head>
				    <title>Div Align Attribute</title>
				  </head>
				  <body>
				    <div align="left">
				      Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt ut
				      labore et dolore magna aliqua.
				    </div>
				  </body>
				</html>
			`,
			expect: []string{
				"Lorem ipsum dolor sit amet, consectetur adipiscing elit",
				"sed do eiusmod tempor incididunt ut",
			},
		},
		{
			lang: "yaml",
			code: `
				---
				# yaml document beginning
				# comment syntax

				name: John Doe
				age: 30

				fruits:
				  - Apple
				  - Banana
				  - Cherry

				person:
				  name: John Doe
				  age: 30
				  address:
				    street: '123 Main St'
				    city: Example City
			`,
			expect: []string{
				"123 Main St",
				"John Doe",
				"Apple",
				"Banana",
			},
		},

		{
			lang: "NoCode",
			code: "test",
			expect: []string{
				"test",
			},
		},
	}
	for _, tc := range tests {
		tt := tc
		t.Run(tt.lang, func(t *testing.T) {
			t.Parallel()

			s := CodeSyntaxHighlight(tt.lang, tt.code)
			for _, expect := range tt.expect {
				require.Contains(t, s, expect)
			}
		})
	}
}

func TestCodeSyntaxHighlightWithStyle_Fallback(t *testing.T) {
	t.Run("invalid style uses fallback", func(t *testing.T) {
		code := `{"test": "json"}`
		// Pass an invalid style to hit the fallback
		s := CodeSyntaxHighlightWithStyle("json", code, "invalid-style-that-does-not-exist")
		require.Contains(t, s, "test")
	})
}
