package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// MaxDepth is the deepest nesting that Decode accepts.
const MaxDepth = 32

// Decode reads exactly one JSON value from data into v, strictly
// (design 4.1, rule 5). It refuses data that is not valid UTF-8, trailing
// data, duplicate keys at any depth, unknown fields, and wrong types.
//
// v must be a pointer to a struct (or other type) with json tags.
//
// Limit: encoding/json matches field names without regard to case, so a key
// "Command" is read as "command". A duplicate check that ignores case is
// done here (so "a" and "A" together are refused), but a reader in another
// language may refuse the wrong case as an unknown field. Signatures cover
// the exact bytes, so this gives nobody any authority.
func Decode(data []byte, v any) error {
	if !utf8.Valid(data) {
		return errors.New("protocol: not valid UTF-8")
	}
	if err := checkDuplicates(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("protocol: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("protocol: trailing data after the JSON value")
	}
	return nil
}

// checkDuplicates walks the JSON tokens and refuses repeated keys in an
// object, and nesting deeper than MaxDepth.
func checkDuplicates(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := walk(dec, 0); err != nil {
		return err
	}
	return nil
}

func walk(dec *json.Decoder, depth int) error {
	if depth > MaxDepth {
		return errors.New("protocol: JSON nested too deeply")
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("protocol: %w", err)
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil // a scalar
	}
	switch d {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return fmt.Errorf("protocol: %w", err)
			}
			key := strings.ToLower(kt.(string))
			if seen[key] {
				return fmt.Errorf("protocol: duplicate key %q", kt.(string))
			}
			seen[key] = true
			if err := walk(dec, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := walk(dec, depth+1); err != nil {
				return err
			}
		}
	}
	_, err = dec.Token() // the closing delimiter
	if err != nil {
		return fmt.Errorf("protocol: %w", err)
	}
	return nil
}
