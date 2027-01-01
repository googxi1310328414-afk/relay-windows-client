package wire

import (
	"crypto/ed25519"
	"errors"
	"net/http"
	"strconv"
	"time"
)

const GPTSwitchPath = "/api/device/gpt-subscription"

// Device selection is scoped to the authenticated employee. No upstream
// identifiers, bearer credentials or owner emails cross the device API.
type GPTDeviceSelection struct {
	Revision  string                  `json:"revision"`
	CurrentID string                  `json:"current_id,omitempty"`
	Required  bool                    `json:"required"`
	Displaced bool                    `json:"displaced,omitempty"`
	Options   []GPTSubscriptionOption `json:"options"`
}

type GPTSubscriptionOption struct {
	DeviceSubscription
	BindingID   string          `json:"binding_id"`
	Legacy      bool            `json:"legacy,omitempty"`
	Unavailable string          `json:"unavailable,omitempty"`
	Quota       *AccountQuota   `json:"quota,omitempty"`
	Used        int             `json:"used"`
	Devices     []GPTSeatDevice `json:"devices,omitempty"`
}

type GPTSeatDevice struct {
	ID         string    `json:"id"`
	Hostname   string    `json:"hostname"`
	OS         string    `json:"os,omitempty"`
	LastSeenAt time.Time `json:"last_seen_at,omitzero"`
	Revision   string    `json:"revision"`
}

type GPTSwitchRequest struct {
	Revision        string `json:"revision"`
	SubscriptionID  string `json:"subscription_id"`
	BindingID       string `json:"binding_id"`
	ReplaceDeviceID string `json:"replace_device_id,omitempty"`
	ReplaceRevision string `json:"replace_revision,omitempty"`
}

// SignDeviceControl uses the existing device envelope, including the exact
// request URI. GPTSwitchPath additionally binds the body digest into that URI.
func SignDeviceControl(req *http.Request, deviceID, sk string, key ed25519.PrivateKey) error {
	if len(key) != ed25519.PrivateKeySize || deviceID == "" || sk == "" {
		return errors.New("device signing key unavailable")
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	nonce, err := RandomHex(16)
	if err != nil {
		return err
	}
	sig, err := SignEnvelope(key, req.Method, req.URL.RequestURI(), sk, deviceID, Version, ts, nonce)
	if err != nil {
		return err
	}
	req.Header.Set(HeaderSK, sk)
	req.Header.Set(HeaderClientVersion, Version)
	req.Header.Set(HeaderDeviceID, deviceID)
	req.Header.Set(HeaderTs, ts)
	req.Header.Set(HeaderNonce, nonce)
	req.Header.Set(HeaderSignature, sig)
	return nil
}
