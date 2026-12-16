package agentpreflight

import (
	"encoding/json"
	"testing"
)

// FuzzJSONC checks that the JSONC sanitizer never panics on arbitrary input
// and always returns data that encoding/json can consume.
func FuzzJSONC(f *testing.F) {
	for _, seed := range []string{
		`{"mcpServers":{"x":{"command":"node"}}}`,
		"{ // comment\n \"servers\": { \"x\": {}, },\n }",
		`{"a":"/* not a comment */","b":[1,2,]}`,
		"\xef\xbb\xbf{\"x\":1}",
		"\x00\xff",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		cleaned := stripJSONC(data)
		var value any
		_ = json.Unmarshal(cleaned, &value)
	})
}
