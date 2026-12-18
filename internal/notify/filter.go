package notify

import (
	"regexp"
	"strings"

	"github.com/yaklang/omniel/internal/detect"
)

type alertFilter struct {
	minSeverity uint8 // 0 = unset; otherwise match a.Severity in [1, minSeverity]
	sources     map[string]struct{}
	sigIDs      map[uint64]struct{}
	includeSigs []*regexp.Regexp
	excludeSigs []*regexp.Regexp
}

func compileFilter(cfg FilterConfig) (*alertFilter, error) {
	f := &alertFilter{minSeverity: uint8(cfg.MinSeverity)}
	if len(cfg.Sources) > 0 {
		f.sources = make(map[string]struct{}, len(cfg.Sources))
		for _, s := range cfg.Sources {
			if s = strings.ToLower(strings.TrimSpace(s)); s != "" {
				f.sources[s] = struct{}{}
			}
		}
	}
	if len(cfg.SignatureIDs) > 0 {
		f.sigIDs = make(map[uint64]struct{}, len(cfg.SignatureIDs))
		for _, id := range cfg.SignatureIDs {
			f.sigIDs[id] = struct{}{}
		}
	}
	for _, pat := range cfg.Signatures {
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, err
		}
		f.includeSigs = append(f.includeSigs, re)
	}
	for _, pat := range cfg.ExcludeSignatures {
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, err
		}
		f.excludeSigs = append(f.excludeSigs, re)
	}
	return f, nil
}

func (f *alertFilter) match(a *detect.Alert) bool {
	if f == nil {
		return true
	}
	if f.minSeverity > 0 && (a.Severity == 0 || a.Severity > f.minSeverity) {
		return false
	}
	if len(f.sources) > 0 {
		if _, ok := f.sources[strings.ToLower(a.Source)]; !ok {
			return false
		}
	}
	if len(f.sigIDs) > 0 {
		if _, ok := f.sigIDs[a.SignatureID]; !ok {
			return false
		}
	}
	if len(f.includeSigs) > 0 {
		matched := false
		for _, re := range f.includeSigs {
			if re.MatchString(a.Signature) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	for _, re := range f.excludeSigs {
		if re.MatchString(a.Signature) {
			return false
		}
	}
	return true
}
