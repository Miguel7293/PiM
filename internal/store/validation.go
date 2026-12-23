package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"github.com/Miguel7293/PiM/internal/findings"
)

// SaveValidation replaces the validation of one finding in a completed scan. The
// rest of the stored result keeps its exact bytes.
//
// An inconclusive validation does not replace a confirmed one of the same image:
// then nothing changes, and the one that stays is returned.
func (s *SQLiteStore) SaveValidation(ctx context.Context, scanID, findingID string, v findings.Validation) (kept *findings.Validation, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin save validation: %w", err)
	}
	defer tx.Rollback()
	// Writing first takes the write lock before the result is read.
	res, err := tx.ExecContext(ctx, `UPDATE scans SET status=status WHERE id=? AND status=?`, scanID, string(ScanCompleted))
	if err != nil {
		return nil, fmt.Errorf("lock scan: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return nil, fmt.Errorf("lock scan: %w", err)
	} else if n == 0 {
		return nil, fmt.Errorf("save validation: scan %q is missing or not completed", scanID)
	}
	var result string
	if err := tx.QueryRowContext(ctx, `SELECT result_json FROM scans WHERE id=?`, scanID).Scan(&result); err != nil {
		return nil, fmt.Errorf("read scan: %w", err)
	}
	updated, before, err := replaceValidation([]byte(result), findingID, v)
	if err != nil {
		return nil, fmt.Errorf("save validation: %w", err)
	}
	if keeps(before, v) {
		return before, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE scans SET result_json=? WHERE id=?`, string(updated), scanID); err != nil {
		return nil, fmt.Errorf("save validation: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit validation: %w", err)
	}
	return nil, nil
}

func keeps(before *findings.Validation, v findings.Validation) bool {
	return before != nil && before.Result == findings.Confirmed && v.Result == findings.Inconclusive &&
		v.ImageDigest != "" && before.ImageDigest == v.ImageDigest
}

// span is a value inside a JSON document.
type span struct {
	key        string
	start, end int
}

// children locates the values directly inside the object or array at the given
// place of doc.
func children(doc []byte, at span) ([]span, error) {
	dec := json.NewDecoder(bytes.NewReader(doc[at.start:at.end]))
	open, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if open != json.Delim('{') && open != json.Delim('[') {
		return nil, errors.New("unexpected value in the stored result")
	}
	var all []span
	for dec.More() {
		var c span
		if open == json.Delim('{') {
			key, err := dec.Token()
			if err != nil {
				return nil, err
			}
			c.key, _ = key.(string)
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		c.end = at.start + int(dec.InputOffset())
		c.start = c.end - len(raw)
		if c.start < at.start || !bytes.Equal(doc[c.start:c.end], raw) {
			return nil, errors.New("the stored result could not be located")
		}
		all = append(all, c)
	}
	return all, nil
}

func child(doc []byte, at span, key string) (found span, ok bool, err error) {
	all, err := children(doc, at)
	for _, c := range all {
		if c.key != key {
			continue
		}
		if ok {
			return span{}, false, fmt.Errorf("repeated %s in the stored result", key)
		}
		found, ok = c, true
	}
	return found, ok, err
}

// replaceValidation returns the new document and the validation that the finding
// had, if any.
func replaceValidation(doc []byte, findingID string, v findings.Validation) ([]byte, *findings.Validation, error) {
	list := span{end: len(doc)}
	for range 2 { // {"findings": {"findings": [...]}}
		var ok bool
		var err error
		if list, ok, err = child(doc, list, "findings"); err != nil || !ok {
			return nil, nil, errors.Join(errors.New("the stored result has no findings"), err)
		}
	}
	all, err := children(doc, list)
	if err != nil {
		return nil, nil, err
	}
	var target span
	var before findings.Finding
	for _, c := range all {
		var f findings.Finding
		if err := json.Unmarshal(doc[c.start:c.end], &f); err != nil {
			return nil, nil, fmt.Errorf("decode finding: %w", err)
		}
		if f.ID != findingID {
			continue
		}
		if target.end != 0 {
			return nil, nil, errors.New("repeated finding ID")
		}
		target, before = c, f
	}
	if target.end == 0 {
		return nil, nil, fmt.Errorf("finding %q not found", findingID)
	}

	value, err := json.Marshal(v)
	if err != nil {
		return nil, nil, fmt.Errorf("encode validation: %w", err)
	}
	old, ok, err := child(doc, target, "validation")
	if err != nil {
		return nil, nil, err
	}
	if !ok {
		// Right after the last field; a finding always has some.
		fields, err := children(doc, target)
		if err != nil {
			return nil, nil, err
		}
		end := fields[len(fields)-1].end
		old = span{start: end, end: end}
		value = append([]byte(`,"validation":`), value...)
	}
	result := bytes.Join([][]byte{doc[:old.start], value, doc[old.end:]}, nil)

	// The finding must be valid and differ only in its validation.
	var after findings.Finding
	if err := json.Unmarshal(result[target.start:target.end+len(result)-len(doc)], &after); err != nil {
		return nil, nil, fmt.Errorf("decode finding: %w", err)
	}
	if err := after.Validate(); err != nil {
		return nil, nil, err
	}
	previous := before.Validation
	before.Validation, after.Validation = nil, nil
	if !json.Valid(result) || !reflect.DeepEqual(before, after) {
		return nil, nil, errors.New("the change would alter more than the validation")
	}
	return result, previous, nil
}
