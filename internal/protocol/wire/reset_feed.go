package wire

import "time"

// ResetPost contains public announcements only. Links are built from the
// verified author and numeric post ID, never from arbitrary upstream URLs.
type ResetPost struct {
	ID           string    `json:"id"`
	Text         string    `json:"text"`
	Kind         string    `json:"kind"`
	PublishedAt  time.Time `json:"published_at"`
	ScheduledFor time.Time `json:"scheduled_for,omitzero"`
	// A confirmed post may also announce the next, separate reset.
	NextScheduledFor time.Time `json:"next_scheduled_for,omitzero"`
	ScheduledBanked  bool      `json:"scheduled_banked,omitempty"`
	// ArrivedAt is a site observation. Confirmed is reserved for the public index.
	ArrivedAt time.Time `json:"arrived_at,omitzero"`
	Before    bool      `json:"before,omitempty"`
	Confirmed bool      `json:"confirmed,omitempty"`
}

type ResetFeed struct {
	// WeeklyResetAt is the last majority rollover seen by Relay, even if
	// the public index has not associated it with an announcement yet.
	WeeklyResetAt time.Time   `json:"weekly_reset_at,omitzero"`
	Posts         []ResetPost `json:"posts"`
	CheckedAt     time.Time   `json:"checked_at,omitzero"`
	UpdatedAt     time.Time   `json:"updated_at,omitzero"`
	NextCheck     time.Time   `json:"next_check,omitzero"`
	Partial       bool        `json:"partial,omitempty"`
	Stale         bool        `json:"stale,omitempty"`
	Sources       []string    `json:"sources"`
}
