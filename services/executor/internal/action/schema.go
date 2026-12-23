package action

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"unicode/utf8"
)

// MaxParamsBytes is the default limit for the size of the params object.
const MaxParamsBytes = 16 << 10

// MaxParamsBytesCeiling is the largest limit an action may opt in to with
// Spec.MaxParamsBytes.
const MaxParamsBytesCeiling = 128 << 10

// FieldType is the type of a parameter.
type FieldType int

// Parameter types.
const (
	String FieldType = iota + 1
	Int
	Bool
	Enum
)

// Field describes one parameter. There are no free-form parameters: every
// accepted field is listed in the schema.
type Field struct {
	Name     string
	Type     FieldType
	Required bool

	// String: MaxLen is required, MinLen and Pattern optional.
	MinLen, MaxLen int
	Pattern        *regexp.Regexp

	// Multiline (String only) additionally allows line feeds, carriage
	// returns and tabs. All other control characters stay forbidden.
	Multiline bool

	// Int: Max must be greater than Min.
	Min, Max int64

	// Enum: allowed values.
	Enum []string
}

// Schema is the list of accepted parameters of an action.
type Schema []Field

// Params holds validated, typed values (string, int64, bool).
type Params map[string]any

// String returns a string or enum parameter ("" if absent).
func (p Params) String(name string) string {
	s, _ := p[name].(string)
	return s
}

// Int returns an int parameter (0 if absent).
func (p Params) Int(name string) int64 {
	n, _ := p[name].(int64)
	return n
}

// Bool returns a bool parameter (false if absent).
func (p Params) Bool(name string) bool {
	b, _ := p[name].(bool)
	return b
}

var fieldNameRE = regexp.MustCompile(`^[a-z][A-Za-z0-9]{0,31}$`)

// check validates the schema definition itself (called by Register).
func (s Schema) check() error {
	seen := map[string]bool{}
	for _, f := range s {
		if !fieldNameRE.MatchString(f.Name) {
			return fmt.Errorf("invalid field name %q", f.Name)
		}
		if seen[f.Name] {
			return fmt.Errorf("duplicate field %q", f.Name)
		}
		seen[f.Name] = true
		switch f.Type {
		case String:
			if f.MaxLen <= 0 || f.MinLen < 0 || f.MinLen > f.MaxLen {
				return fmt.Errorf("field %q: string needs 0 <= MinLen <= MaxLen and MaxLen > 0", f.Name)
			}
		case Int:
			if f.Max <= f.Min {
				return fmt.Errorf("field %q: int needs Max > Min", f.Name)
			}
		case Bool:
		case Enum:
			if len(f.Enum) == 0 {
				return fmt.Errorf("field %q: enum needs values", f.Name)
			}
		default:
			return fmt.Errorf("field %q: unknown type", f.Name)
		}
		if f.Multiline && f.Type != String {
			return fmt.Errorf("field %q: multiline is only valid for strings", f.Name)
		}
	}
	return nil
}

func invalidParams(format string, a ...any) *Error {
	return newError(CodeInvalidParams, fmt.Sprintf(format, a...))
}

// Validate checks raw against the schema and returns typed values. Unknown
// fields, wrong types and out-of-range values are rejected. Error messages
// never echo parameter values.
func (s Schema) Validate(raw json.RawMessage) (Params, error) {
	return s.ValidateLimit(raw, MaxParamsBytes)
}

// ValidateLimit is Validate with an explicit limit for the size of raw.
func (s Schema) ValidateLimit(raw json.RawMessage, limit int) (Params, error) {
	if len(raw) > limit {
		return nil, invalidParams("params too large")
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		trimmed = []byte("{}")
	}
	var obj map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, invalidParams("params must be a JSON object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, invalidParams("params must be a single JSON object")
	}

	known := map[string]bool{}
	for _, f := range s {
		known[f.Name] = true
	}
	for name := range obj {
		if !known[name] {
			return nil, invalidParams("unknown parameter")
		}
	}

	out := Params{}
	for _, f := range s {
		v, present := obj[f.Name]
		if !present {
			if f.Required {
				return nil, invalidParams("missing required parameter %q", f.Name)
			}
			continue
		}
		if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return nil, invalidParams("parameter %q must not be null", f.Name)
		}
		val, err := f.decode(v)
		if err != nil {
			return nil, err
		}
		out[f.Name] = val
	}
	return out, nil
}

func (f Field) decode(v json.RawMessage) (any, error) {
	switch f.Type {
	case String, Enum:
		var str string
		if err := json.Unmarshal(v, &str); err != nil {
			return nil, invalidParams("parameter %q must be a string", f.Name)
		}
		if !utf8.ValidString(str) {
			return nil, invalidParams("parameter %q is not valid UTF-8", f.Name)
		}
		for _, r := range str {
			if f.Multiline && f.Type == String && (r == '\n' || r == '\r' || r == '\t') {
				continue
			}
			if r < 0x20 || r == 0x7f {
				return nil, invalidParams("parameter %q contains control characters", f.Name)
			}
		}
		if f.Type == Enum {
			for _, allowed := range f.Enum {
				if str == allowed {
					return str, nil
				}
			}
			return nil, invalidParams("parameter %q is not an allowed value", f.Name)
		}
		n := utf8.RuneCountInString(str)
		if n < f.MinLen || n > f.MaxLen {
			return nil, invalidParams("parameter %q has invalid length", f.Name)
		}
		if f.Pattern != nil && !f.Pattern.MatchString(str) {
			return nil, invalidParams("parameter %q has invalid format", f.Name)
		}
		return str, nil
	case Int:
		var n int64
		if err := json.Unmarshal(v, &n); err != nil {
			return nil, invalidParams("parameter %q must be an integer", f.Name)
		}
		if n < f.Min || n > f.Max {
			return nil, invalidParams("parameter %q is out of range", f.Name)
		}
		return n, nil
	case Bool:
		var b bool
		if err := json.Unmarshal(v, &b); err != nil {
			return nil, invalidParams("parameter %q must be a boolean", f.Name)
		}
		return b, nil
	}
	return nil, invalidParams("parameter %q has unsupported type", f.Name)
}

// Digest returns the SHA-256 of the canonical encoding of validated params
// (encoding/json sorts map keys and emits no whitespace). Nil and empty params
// give the same digest. Confirmation tokens are bound to it.
func (p Params) Digest() [sha256.Size]byte {
	if p == nil {
		p = Params{}
	}
	b, err := json.Marshal(map[string]any(p))
	if err != nil {
		// Validated params are plain JSON values, so this cannot happen. Fall
		// back to a digest no token carries, so the check fails closed.
		return [sha256.Size]byte{}
	}
	return sha256.Sum256(b)
}
