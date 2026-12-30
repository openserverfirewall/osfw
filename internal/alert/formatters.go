package alert

import (
	"fmt"
	"strings"
)

// FormatSlackPayload renders ev as a Slack Incoming Webhook JSON body.
func FormatSlackPayload(ev Event) map[string]any {
	emoji := ":shield:"
	switch strings.ToLower(ev.Severity) {
	case "critical":
		emoji = ":rotating_light:"
	case "high":
		emoji = ":warning:"
	}
	text := fmt.Sprintf("%s *[OSFW %s]* `%s`", emoji, strings.ToUpper(ev.Severity), ev.Kind)
	if ev.Target != "" {
		text += fmt.Sprintf(" (`%s`)", ev.Target)
	}
	text += "\n" + ev.Message
	return map[string]any{"text": text}
}

// FormatDiscordPayload renders ev as a Discord Webhook JSON body.
func FormatDiscordPayload(ev Event) map[string]any {
	color := 0x0d9488 // teal
	switch strings.ToLower(ev.Severity) {
	case "critical":
		color = 0xe11d48 // red
	case "high":
		color = 0xf59e0b // amber
	}
	return map[string]any{
		"embeds": []map[string]any{{
			"title":       fmt.Sprintf("[OSFW] %s — %s", strings.ToUpper(ev.Severity), ev.Kind),
			"description": ev.Message,
			"color":       color,
		}},
	}
}

// FormatTelegramPayload renders ev as a Telegram Bot API `sendMessage` JSON body.
func FormatTelegramPayload(chatID string, ev Event) map[string]any {
	text := fmt.Sprintf("[OSFW %s] %s", strings.ToUpper(ev.Severity), ev.Kind)
	if ev.Target != "" {
		text += fmt.Sprintf(" (%s)", ev.Target)
	}
	text += "\n" + ev.Message
	return map[string]any{
		"chat_id": chatID,
		"text":    text,
	}
}
