package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/yaklang/omniel/internal/detect"
)

const (
	maxDetailRunes = 512
	maxFeishuReply = 1 << 20
)

type feishuSender struct {
	url    string
	secret string
	client *http.Client
	now    func() time.Time
}

func newFeishuSender(cfg ChannelConfig, client *http.Client) *feishuSender {
	if client == nil {
		client = &http.Client{}
	}
	return &feishuSender{
		url:    cfg.URL,
		secret: cfg.Secret,
		client: client,
		now:    time.Now,
	}
}

type feishuPayload struct {
	Timestamp string     `json:"timestamp,omitempty"`
	Sign      string     `json:"sign,omitempty"`
	MsgType   string     `json:"msg_type"`
	Card      feishuCard `json:"card"`
}

type feishuCard struct {
	Header   feishuHeader    `json:"header"`
	Elements []feishuElement `json:"elements"`
}

type feishuHeader struct {
	Template string     `json:"template"`
	Title    feishuText `json:"title"`
}

type feishuElement struct {
	Tag    string        `json:"tag"`
	Text   *feishuText   `json:"text,omitempty"`
	Fields []feishuField `json:"fields,omitempty"`
}

type feishuField struct {
	IsShort bool       `json:"is_short"`
	Text    feishuText `json:"text"`
}

type feishuText struct {
	Tag     string `json:"tag"`
	Content string `json:"content"`
}

type feishuResponse struct {
	Code          *int   `json:"code"`
	Msg           string `json:"msg"`
	StatusCode    *int   `json:"StatusCode"` // older replies
	StatusMessage string `json:"StatusMessage"`
}

// FeishuSign computes the Feishu custom bot webhook HMAC-SHA256 signature for
// the given secret and Unix timestamp (seconds).
func FeishuSign(secret string, timestamp int64) string {
	stringToSign := strconv.FormatInt(timestamp, 10) + "\n" + secret
	mac := hmac.New(sha256.New, []byte(stringToSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func (s *feishuSender) buildPayload(n Notification) feishuPayload {
	a := n.Alert
	title := fmt.Sprintf("[%s] %s", strings.ToUpper(severityTitle(a.Severity)), fallback(a.Signature, "Omniel Alert"))
	if n.Count > 1 {
		title = fmt.Sprintf("%s (x%d)", title, n.Count)
	}

	fields := []feishuField{
		larkField("Severity", severityTitle(a.Severity)),
		larkField("Source", formatSource(a.Source, a.Type)),
		larkField("Source Endpoint", formatEndpoint(a.SrcIP, a.SrcPort)),
		larkField("Dest Endpoint", formatEndpoint(a.DstIP, a.DstPort)),
		larkField("Protocol", formatProto(a.Transport, a.AppProto)),
		larkField("Category", fallback(a.Category, "-")),
		larkField("Count", strconv.Itoa(maxInt(n.Count, 1))),
		larkField("Time (UTC)", notificationTime(n).Format(time.RFC3339)),
	}
	if a.SignatureID != 0 {
		fields = append(fields, larkField("Signature ID", strconv.FormatUint(a.SignatureID, 10)))
	}
	if a.CommunityID != "" {
		fields = append(fields, larkField("Community ID", a.CommunityID))
	}

	elements := []feishuElement{{Tag: "div", Fields: fields}}
	if a.XFF != "" {
		elements = append(elements, feishuElement{
			Tag:  "div",
			Text: &feishuText{Tag: "plain_text", Content: "Forwarded For: " + truncateRunes(a.XFF, maxDetailRunes)},
		})
	}

	var notes []string
	if a.Action != "" {
		notes = append(notes, "**Action:** "+a.Action)
	}
	if a.Detail != "" {
		notes = append(notes, "**Detail:** "+truncateRunes(a.Detail, maxDetailRunes))
	}
	if n.Count > 1 && n.FirstTsNs > 0 && n.LastTsNs > n.FirstTsNs {
		notes = append(notes, fmt.Sprintf("**Window:** %s ~ %s",
			time.Unix(0, n.FirstTsNs).UTC().Format(time.RFC3339),
			time.Unix(0, n.LastTsNs).UTC().Format(time.RFC3339)))
	}
	if len(notes) > 0 {
		elements = append(elements, feishuElement{
			Tag:  "div",
			Text: &feishuText{Tag: "lark_md", Content: strings.Join(notes, "\n")},
		})
	}

	p := feishuPayload{
		MsgType: "interactive",
		Card: feishuCard{
			Header: feishuHeader{
				Template: feishuTemplate(a.Severity),
				Title:    feishuText{Tag: "plain_text", Content: title},
			},
			Elements: elements,
		},
	}
	if s.secret != "" {
		ts := s.now().Unix()
		p.Timestamp = strconv.FormatInt(ts, 10)
		p.Sign = FeishuSign(s.secret, ts)
	}
	return p
}

func (s *feishuSender) Send(ctx context.Context, n Notification) error {
	body, err := json.Marshal(s.buildPayload(n))
	if err != nil {
		return permanentError{err: err}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		return permanentError{err: err}
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return httpStatusError(resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxFeishuReply))
	if err != nil {
		return fmt.Errorf("feishu reply: %w", err)
	}
	if len(raw) == 0 {
		return nil
	}
	var fr feishuResponse
	if err := json.Unmarshal(raw, &fr); err != nil {
		return fmt.Errorf("feishu reply: %w", err)
	}
	if fr.Code == nil && fr.StatusCode == nil {
		return errors.New("feishu reply has no result code")
	}
	if fr.Code != nil && *fr.Code != 0 {
		err := fmt.Errorf("feishu code %d: %s", *fr.Code, fr.Msg)
		if *fr.Code == 19021 { // signature mismatch
			return permanentError{err: err}
		}
		return err
	}
	if fr.StatusCode != nil && *fr.StatusCode != 0 {
		err := fmt.Errorf("feishu status %d: %s", *fr.StatusCode, fr.StatusMessage)
		if *fr.StatusCode == 19021 {
			return permanentError{err: err}
		}
		return err
	}
	return nil
}

func (s *feishuSender) Close() error { return nil }

func larkField(label, value string) feishuField {
	return feishuField{
		IsShort: true,
		Text:    feishuText{Tag: "lark_md", Content: fmt.Sprintf("**%s**\n%s", label, value)},
	}
}

func feishuTemplate(sev uint8) string {
	switch sev {
	case detect.SeverityHigh:
		return "red"
	case detect.SeverityMedium:
		return "orange"
	case detect.SeverityLow:
		return "blue"
	default:
		return "grey"
	}
}

func severityTitle(sev uint8) string {
	if s := severityLabel(sev); s != "" {
		return s
	}
	return "unknown"
}

func formatSource(source, typ string) string {
	switch {
	case source != "" && typ != "":
		return source + "/" + typ
	case source != "":
		return source
	case typ != "":
		return typ
	default:
		return "-"
	}
}

func fallback(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func truncateRunes(s string, limit int) string {
	r := []rune(s)
	if len(r) <= limit {
		return s
	}
	return string(r[:limit]) + "..."
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
