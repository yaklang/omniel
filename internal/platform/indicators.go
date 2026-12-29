package platform

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"
)

type feedIdentity struct {
	Platform, Group, Integration string
}

func (c config) feedID() feedIdentity {
	return feedIdentity{c.PlatformURL, c.Group.ID, c.grant("intel").IntegrationID}
}

type snapshot struct {
	Owner  feedIdentity
	Synced time.Time
	Data   []byte
}

func (s *Service) intelFile() string { return filepath.Join(s.dir, "link-intel.json") }

var errSnapshot = errors.New("无法读写情报快照，请检查数据目录")

// Preserve the original CSV bytes (including quoted fields) for the manager.
// The feed parser validates the remaining records before publication.
func unexpired(data []byte, now time.Time) ([]byte, error) {
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = -1
	r.TrimLeadingSpace = true
	r.ReuseRecord = true
	out := data[:0]
	for {
		start := r.InputOffset()
		row, err := r.Read()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		if start != 0 && len(row) == 6 && row[5] != "" {
			expires, err := time.Parse(time.RFC3339Nano, row[5])
			if err != nil {
				return nil, err
			}
			if !expires.IsZero() && !now.Before(expires) {
				continue
			}
		}
		out = append(out, data[start:r.InputOffset()]...)
	}
}

func (s *Service) clearFeed() error {
	_, _ = s.feed.Replace(nil)
	if s.publish != nil {
		s.publish(nil)
	}
	s.mu.Lock()
	s.status.Indicators = 0
	s.status.Synced = time.Time{}
	s.mu.Unlock()
	if err := os.Remove(s.intelFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errSnapshot
	}
	return nil
}

func (s *Service) restoreFeed(c config, st *status) error {
	g := c.grant("intel")
	now := time.Now()
	if c.Disabled || g.Token == "" || !g.ExpiresAt.IsZero() && !now.Before(g.ExpiresAt) {
		return s.clearFeed()
	}
	if s.cfg.has("intel") && s.cfg.feedID() != c.feedID() {
		return s.clearFeed()
	}
	b, err := os.ReadFile(s.intelFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var last snapshot
	if err != nil || json.Unmarshal(b, &last) != nil || len(last.Data) > 32<<20 {
		return errSnapshot
	}
	if last.Owner != c.feedID() {
		return s.clearFeed()
	}
	data, err := unexpired(last.Data, now)
	if err != nil {
		return errSnapshot
	}
	count, err := s.feed.Replace(data)
	if err != nil {
		return errSnapshot
	}
	st.Synced, st.Indicators = last.Synced, count
	if s.publish != nil {
		s.publish(data)
	}
	return nil
}

func (s *Service) pull(ctx context.Context, now time.Time) error {
	s.lastPull = now
	_, data, err := s.request(ctx, s.cfg.PlatformURL, "intel?format=csv", s.cfg.grant("intel"), nil)
	if err != nil {
		if err == errExpired || err == errPermission {
			if clearErr := s.clearFeed(); clearErr != nil {
				return clearErr
			}
		}
		return err
	}
	count, err := s.feed.Replace(data)
	if err != nil {
		return errors.New("情报格式错误或情报源重名")
	}
	if s.publish != nil {
		s.publish(data)
	}
	s.mu.Lock()
	s.status.Indicators = count
	s.status.Synced = now
	s.mu.Unlock()
	b, err := json.Marshal(snapshot{Owner: s.cfg.feedID(), Synced: now, Data: data})
	if err != nil || save(s.intelFile(), b) != nil {
		return errSnapshot
	}
	return nil
}
