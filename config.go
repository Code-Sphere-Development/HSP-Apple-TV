package main

import (
	"encoding/json"
	"errors"
	"time"
)

// config is the plugin configuration (plugin/schema.json), defaults applied.
// Apple TVs are not configured here: they are paired through "Gerät
// hinzufügen" and kept in devices.json of the data directory.
type config struct {
	PollSeconds int
}

const (
	defaultPollSeconds = 10
	minPollSeconds     = 5
	maxPollSeconds     = 300
)

func (c config) pollEvery() time.Duration { return time.Duration(c.PollSeconds) * time.Second }

func parseConfig(raw json.RawMessage) (config, error) {
	var in struct {
		PollSeconds *int `json:"poll_seconds"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &in); err != nil {
			return config{}, errors.New("configuration is not a JSON object of the expected shape")
		}
	}
	c := config{PollSeconds: defaultPollSeconds}
	if in.PollSeconds != nil {
		if *in.PollSeconds < minPollSeconds || *in.PollSeconds > maxPollSeconds {
			return config{}, errors.New("poll_seconds must be between 5 and 300")
		}
		c.PollSeconds = *in.PollSeconds
	}
	return c, nil
}
