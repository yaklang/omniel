package schema

import (
	"reflect"
	"strings"
)

// Shark field trees are map[string]any with display-style key names.
// These helpers read them without caring about the concrete integer type
// a parser chose.

func get(v any, path ...string) any {
	for _, k := range path {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[k]
	}
	return v
}

// own is str for borrowed field trees: the result outlives VisitFields.
func own(v any) string {
	if s, ok := v.(string); ok {
		return strings.Clone(s)
	}
	return str(v)
}

func str(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []byte:
		return string(t)
	}
	return ""
}

func num(v any) uint64 {
	switch t := v.(type) {
	case uint8:
		return uint64(t)
	case uint16:
		return uint64(t)
	case uint32:
		return uint64(t)
	case uint64:
		return t
	case uint:
		return uint64(t)
	case int8:
		return uint64(t)
	case int16:
		return uint64(t)
	case int32:
		return uint64(t)
	case int64:
		return uint64(t)
	case int:
		return uint64(t)
	case float64:
		return uint64(t)
	}
	return 0
}

func boolean(v any) bool {
	b, _ := v.(bool)
	return b
}

// list returns the elements of any slice shape shark produces
// ([]any, []map[string]any, []string, []int64, ...).
func list(v any) []any {
	switch t := v.(type) {
	case nil:
		return nil
	case []any:
		return t
	case []map[string]any:
		out := make([]any, len(t))
		for i, m := range t {
			out[i] = m
		}
		return out
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Slice || rv.Type().Elem().Kind() == reflect.Uint8 {
		return nil
	}
	out := make([]any, rv.Len())
	for i := range out {
		out[i] = rv.Index(i).Interface()
	}
	return out
}

func strs(v any) []string {
	var out []string
	for _, x := range list(v) {
		if s := str(x); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func int32s(v any) []int32 {
	var out []int32
	for _, x := range list(v) {
		out = append(out, int32(num(x)))
	}
	return out
}

// header returns an owned copy of the first value of an HTTP/1 header
// from shark's "Name: value" list.
func header(lines []string, name string) string {
	for _, l := range lines {
		k, v, ok := strings.Cut(l, ":")
		if ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return strings.Clone(strings.TrimSpace(v))
		}
	}
	return ""
}
