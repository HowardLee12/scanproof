package notify

import (
	"fmt"
	"html"
	"strings"
)

// Google Chat limits. A message may be at most 32,000 bytes of JSON. The
// per-part limits below keep a normal message far under that; the final size
// check is a backstop for unusual input, since HTML escaping and JSON
// escaping can each grow text several times.
const (
	gchatMessageMax     = 32000
	gchatTitleMax       = 200
	gchatSummaryMax     = 1000
	gchatViolationLines = 10
	gchatViolationMax   = 400
	gchatFieldMax       = 250
	gchatFieldsMax      = 10
	gchatFallbackMax    = 300
)

// GoogleChatPayload builds a Google Chat incoming-webhook body: one card.
//
// Card text is a small HTML subset, so every piece of scan output (image
// names, packages, reasons) is HTML-escaped and cannot add formatting,
// links or mentions. Text is cut before it is escaped, so an entity is
// never split. The card header is plain text and is not escaped.
func GoogleChatPayload(m Message) ([]byte, error) {
	sections := []any{gchatSection("", gchatTextParagraph(gchatVerdictLine(m)))}
	if fields := gchatFields(m.Fields); len(fields) > 0 {
		sections = append(sections, gchatSection("", fields...))
	}
	if v := gchatViolations(m); v != "" {
		sections = append(sections, gchatSection("Violations", gchatTextParagraph(v)))
	}
	if u, ok := httpsURL(m.URL); ok {
		sections = append(sections, gchatSection("", map[string]any{
			"buttonList": map[string]any{"buttons": []any{map[string]any{
				"text":    "CI run",
				"onClick": map[string]any{"openLink": map[string]string{"url": u.String()}},
			}}},
		}))
	}
	card := map[string]any{
		"header": map[string]string{
			"title":    truncate(m.Title, gchatTitleMax),
			"subtitle": "Report " + truncate(m.ReportID, gchatTitleMax),
		},
		"sections": sections,
	}
	raw, err := encode(map[string]any{
		// Plain text shown where the card cannot be, such as phone
		// notifications. Unlike "text", it is not shown above the card.
		"fallbackText": truncate(m.Title+" · "+m.Summary, gchatFallbackMax),
		"cardsV2":      []any{map[string]any{"cardId": "scanproof", "card": card}},
	})
	if err != nil {
		return nil, err
	}
	if len(raw) > gchatMessageMax {
		return nil, fmt.Errorf("card is %d bytes, over the %d-byte message limit", len(raw), gchatMessageMax)
	}
	return raw, nil
}

func gchatSection(header string, widgets ...any) map[string]any {
	s := map[string]any{"widgets": widgets}
	if header != "" {
		s["header"] = header
	}
	return s
}

func gchatTextParagraph(text string) map[string]any {
	return map[string]any{"textParagraph": map[string]string{"text": text}}
}

// gchatVerdictLine shows the verdict in its PDF colour, then the summary.
func gchatVerdictLine(m Message) string {
	return fmt.Sprintf(`<b><font color="#%06x">%s</font></b> · %s`,
		verdictColor(m.Verdict),
		html.EscapeString(string(m.Verdict)),
		html.EscapeString(truncate(m.Summary, gchatSummaryMax)))
}

func gchatFields(fields []Field) []any {
	out := make([]any, 0, min(len(fields), gchatFieldsMax))
	for i, f := range fields {
		if i == gchatFieldsMax {
			break
		}
		out = append(out, map[string]any{"decoratedText": map[string]any{
			"topLabel": html.EscapeString(truncate(f.Name, gchatFieldMax)),
			"text":     html.EscapeString(truncate(f.Value, gchatFieldMax)),
			"wrapText": true,
		}})
	}
	return out
}

// gchatViolations lists one violation per line. Each line is cut on its own
// and the count of the rest always comes last, so a long list never loses it.
func gchatViolations(m Message) string {
	if len(m.Violations) == 0 {
		return ""
	}
	shown, more := m.Violations, m.MoreViolations
	if len(shown) > gchatViolationLines {
		shown, more = shown[:gchatViolationLines], more+len(shown)-gchatViolationLines
	}
	lines := make([]string, 0, len(shown)+1)
	for _, v := range shown {
		lines = append(lines, "• "+html.EscapeString(truncate(v, gchatViolationMax)))
	}
	if more > 0 {
		lines = append(lines, fmt.Sprintf("…and %d more", more))
	}
	return strings.Join(lines, "<br>")
}
