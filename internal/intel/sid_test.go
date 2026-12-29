package intel

import (
	"os"
	"regexp"
	"strconv"
	"testing"
)

func TestSuricataSIDRange(t *testing.T) {
	for kind, id := range signatureIDs {
		if id < 9200001 || id > 9200008 {
			t.Errorf("intel %s ID %d outside 9200001-9200008", kind, id)
		}
	}

	rules, err := os.ReadFile("../../deploy/suricata/omniel.rules")
	if err != nil {
		t.Fatal(err)
	}
	matches := regexp.MustCompile(`\bsid:\s*(\d+);`).FindAllSubmatch(rules, -1)
	if len(matches) == 0 {
		t.Fatal("no Suricata SIDs found")
	}
	seen := make(map[int]bool)
	for _, match := range matches {
		id, err := strconv.Atoi(string(match[1]))
		if err != nil || id < 9200010 || id > 9200099 || seen[id] {
			t.Errorf("invalid or duplicate local SID %s", match[1])
		}
		seen[id] = true
	}
}
