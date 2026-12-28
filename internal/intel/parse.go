package intel

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// maxRemoteIndex limits the estimated memory of one remote feed's index: a
// response of short lines needs many times its own size.
var maxRemoteIndex = 1 << 30

// maxRowCommas limits one row of a remote CSV feed: csv.Reader needs about 60
// bytes per column before it returns the row.
const maxRowCommas = 1 << 20

var errRowSize = errors.New("too many columns in a row of a remote feed")

// rowReader fails once more than maxRowCommas are read since n was reset.
// Quoted commas count too, as do those in comments before the row. Those
// already buffered with the previous row do not.
type rowReader struct {
	io.Reader
	n int
}

func (r *rowReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.n += bytes.Count(p[:n], []byte(","))
	if r.n > maxRowCommas {
		return n, errRowSize
	}
	return n, err
}

// recordReader empties the lines between CSV records that are blank or
// comments, indented or not, which csv.Reader takes for records if they have
// leading space. It keeps the newlines, for the positions in errors, and
// quoted fields that span lines.
type recordReader struct {
	io.Reader
	record, comment, quoted bool
}

func (r *recordReader) Read(p []byte) (int, error) {
	for {
		n, err := r.Reader.Read(p)
		out := p[:0]
		for _, b := range p[:n] {
			if b == '\n' && !r.quoted {
				r.record, r.comment = false, false
				out = append(out, b)
				continue
			}
			if !r.record && !r.comment {
				r.comment = b == '#'
				r.record = !r.comment && !strings.ContainsRune(" \t\r\v\f", rune(b))
			}
			if r.record {
				r.quoted = r.quoted != (b == '"')
				out = append(out, b)
			}
		}
		if len(out) > 0 || err != nil || len(p) == 0 {
			return len(out), err
		}
	}
}

func (s Source) parse(src io.Reader) (*index, error) {
	r := bufio.NewReader(src)
	if b, _ := r.Peek(3); string(b) == "\ufeff" { // optional UTF-8 byte order mark
		r.Discard(len(b))
	}
	x := new(index)
	if s.URL != "" {
		x.limit = maxRemoteIndex
	}
	base := Indicator{Feed: s.Name, Type: s.Type, Source: s.Name, Confidence: s.Confidence, Tags: s.Tags, Expires: s.Expires}
	switch s.Format {
	case "csv":
		return x, x.readCSV(r, base)
	case "stix":
		return x, x.readSTIX(r, base)
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, math.MaxInt) // the feed size is the only limit
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		i := base
		i.Value = line
		if i.Type == "" {
			sep := strings.IndexAny(line, " \t")
			if sep < 0 {
				return nil, fmt.Errorf("line %d: expected type and value", n)
			}
			i.Type, i.Value = line[:sep], line[sep+1:]
		}
		if err := x.add(i); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
	}
	return x, sc.Err()
}

// A fixed type reads column one (e.g. SSLBL JA3). Mixed feeds have
// type,value[,source,confidence,tags,expires] with an optional header.
func (x *index) readCSV(r io.Reader, base Indicator) error {
	rows := &rowReader{Reader: r}
	if x.limit > 0 {
		r = rows
	}
	c := csv.NewReader(&recordReader{Reader: r})
	c.FieldsPerRecord = -1
	c.TrimLeadingSpace = true
	c.ReuseRecord = true
	for n := 1; ; n++ {
		rows.n = 0
		row, err := c.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if n == 1 && (base.Type != "" && row[0] == "value" || base.Type == "" && row[0] == "type") {
			continue
		}
		i := base
		if i.Type != "" {
			i.Value = row[0]
		} else {
			if len(row) < 2 || len(row) > 6 {
				return fmt.Errorf("row %d: expected 2 to 6 columns", n)
			}
			i.Type, i.Value = row[0], row[1]
			if len(row) > 2 && row[2] != "" {
				i.Source = row[2]
			}
			if len(row) > 3 && row[3] != "" {
				i.Confidence, err = strconv.Atoi(row[3])
				if err != nil {
					return fmt.Errorf("row %d: invalid confidence", n)
				}
			}
			if len(row) > 4 && row[4] != "" {
				if err := x.grow(tagSize * (strings.Count(row[4], "|") + 1)); err != nil {
					return fmt.Errorf("row %d: %w", n, err)
				}
				i.Tags = strings.Split(row[4], "|")
			}
			if len(row) > 5 && row[5] != "" {
				i.Expires, err = time.Parse(time.RFC3339Nano, row[5])
				if err != nil {
					return fmt.Errorf("row %d: invalid expiry", n)
				}
			}
		}
		if err := x.add(i); err != nil {
			return fmt.Errorf("row %d: %w", n, err)
		}
	}
}

type stixObject struct {
	Type        string          `json:"type"`
	PatternType string          `json:"pattern_type"`
	Pattern     string          `json:"pattern"`
	Revoked     bool            `json:"revoked"`
	Confidence  *int            `json:"confidence"`
	Labels      json.RawMessage `json:"labels"` // decoded by addSTIX within the limit
	ValidFrom   time.Time       `json:"valid_from"`
	ValidUntil  time.Time       `json:"valid_until"`
}

// Anchor the entire comparison. Extracting one clause of AND/OR would
// silently change the indicator's meaning.
var comparison = regexp.MustCompile(`^\s*\[\s*([a-z0-9-]+:(?:value|hashes\.(?:[A-Z0-9-]+|'[A-Z0-9-]+')))\s*=\s*'([^'\\]+)'\s*\]\s*$`)
var stixTypes = map[string]string{
	"ipv4-addr:value": "ip", "ipv6-addr:value": "ip", "domain-name:value": "domain", "url:value": "url",
	"file:hashes.MD5": "md5", "file:hashes.SHA-1": "sha1", "file:hashes.SHA-256": "sha256",
	"x509-certificate:hashes.SHA-256": "cert_sha256",
}

func (x *index) readSTIX(r io.Reader, base Indicator) error {
	dec := json.NewDecoder(r)
	var doc struct {
		stixObject
		Objects json.RawMessage `json:"objects"`
	}
	if err := dec.Decode(&doc); err != nil {
		return err
	}
	if dec.Decode(new(json.RawMessage)) != io.EOF {
		return errors.New("trailing STIX data")
	}
	switch doc.Type {
	case "indicator":
		return x.addSTIX(0, doc.stixObject, base)
	case "bundle":
	default:
		return errors.New("expected STIX bundle or indicator")
	}
	// One object at a time: decoded objects are far larger than their JSON.
	dec = json.NewDecoder(bytes.NewReader(doc.Objects))
	if t, _ := dec.Token(); t != json.Delim('[') {
		return errors.New("missing STIX objects")
	}
	for n := 0; dec.More(); n++ {
		var o stixObject
		if err := dec.Decode(&o); err != nil {
			return fmt.Errorf("object %d: %w", n, err)
		}
		if err := x.addSTIX(n, o, base); err != nil {
			return err
		}
	}
	return nil
}

func (x *index) addSTIX(n int, o stixObject, i Indicator) error {
	if o.Type != "indicator" || o.Revoked {
		return nil
	}
	m := comparison.FindStringSubmatch(o.Pattern)
	if m == nil || o.PatternType != "stix" {
		return fmt.Errorf("object %d: unsupported STIX pattern", n)
	}
	i.Type, i.Value = stixTypes[strings.ReplaceAll(m[1], "'", "")], m[2]
	if i.Type == "" {
		return fmt.Errorf("object %d: unsupported STIX property", n)
	}
	if o.Confidence != nil {
		i.Confidence = *o.Confidence
	}
	if o.Labels != nil {
		count := bytes.Count(o.Labels, []byte(",")) + 1 // or more, with commas in labels
		if err := x.grow(tagSize * count); err != nil {
			return fmt.Errorf("object %d: %w", n, err)
		}
		tags := make([]string, 0, count)
		if err := json.Unmarshal(o.Labels, &tags); err != nil {
			return fmt.Errorf("object %d: %w", n, err)
		}
		if tags != nil { // not null
			i.Tags = tags
		}
	}
	i.ValidFrom = o.ValidFrom
	if !o.ValidUntil.IsZero() {
		i.Expires = o.ValidUntil
	}
	if err := x.add(i); err != nil {
		return fmt.Errorf("object %d: %w", n, err)
	}
	return nil
}
