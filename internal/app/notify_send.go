package app

import (
	"context"
	"fmt"
	"net/http"

	"github.com/HowardLee12/scanproof/internal/notify"
)

// postToTargets sends msg to every target and logs each outcome on
// stderr. A failure only warns: notifications never change the exit code.
// The log names the target, never its webhook URL.
func postToTargets(ctx context.Context, env Env, targets []notify.Target, msg notify.Message) {
	client := env.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: notifyTimeout}
	}
	sender := notify.Sender{Client: client, UserAgent: "scanproof/" + Version + " (+https://github.com/HowardLee12/scanproof)"}
	for _, t := range targets {
		if err := sender.Send(ctx, t, msg); err != nil {
			fmt.Fprintf(env.Stderr, "scanproof: warning: %s notification failed: %v\n", t.Name, err)
			continue
		}
		fmt.Fprintf(env.Stderr, "scanproof: %s notification sent\n", t.Name)
	}
}
