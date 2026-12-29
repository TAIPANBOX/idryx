package sink

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/TAIPANBOX/idryx/internal/model"
)

// Slack posts alerts to an incoming-webhook URL as a formatted message.
type Slack struct {
	webhookURL string
	min        model.Severity
	client     *http.Client
}

// NewSlack returns a Slack sink that sends alerts at or above min severity.
func NewSlack(webhookURL string, min model.Severity) *Slack {
	return &Slack{
		webhookURL: webhookURL,
		min:        min,
		client:     &http.Client{Timeout: 10 * time.Second},
	}
}

func (s *Slack) Name() string { return "slack" }

type slackPayload struct {
	Text string `json:"text"`
}

// slackText makes text a producer may have written stay text in a message: &, <
// and > as Slack asks, or "<!channel>" would call everybody and "<url|name>"
// would show a link under another name, and anything that would start a new line
// or not show, escaped, or one alert could be drawn as two.
func slackText(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '&':
			b.WriteString("&amp;")
		case r == '<':
			b.WriteString("&lt;")
		case r == '>':
			b.WriteString("&gt;")
		case !unicode.IsPrint(r):
			q := strconv.QuoteRuneToASCII(r)
			b.WriteString(q[1 : len(q)-1])
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (s *Slack) Send(alerts []model.Alert) error {
	alerts = AtLeast(alerts, s.min)
	if len(alerts) == 0 {
		return nil
	}

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "*idryx: %d alert(s)*\n", len(alerts))
	for _, a := range alerts {
		fmt.Fprintf(&buf, "• [%s] `%s` %s — %s\n",
			a.Severity, a.Detector, slackText(a.IdentityID), slackText(a.Summary))
	}

	body, err := json.Marshal(slackPayload{Text: buf.String()})
	if err != nil {
		return err
	}
	resp, err := s.client.Post(s.webhookURL, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("slack webhook returned %d", resp.StatusCode)
	}
	return nil
}
