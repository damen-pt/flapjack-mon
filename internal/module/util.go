package module

import (
	"bytes"
	"io"
	"strings"
)

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

func trimJSONErr(s string) string { return strings.TrimPrefix(s, "json: ") }
