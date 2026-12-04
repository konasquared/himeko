// Package directory implements the Himeko v0.1 directory server HTTP and
// WebSocket signaling client (§2).
package directory

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	hcrypto "himeko/client/internal/crypto"
)

const (
	defaultHTTPTimeout     = 15 * time.Second
	defaultFreshnessWindow = 60 * time.Second
	defaultBackoffMin      = 250 * time.Millisecond
	defaultBackoffMax      = 30 * time.Second
)

var (
	ErrNotConnected       = errors.New("directory: websocket not connected")
	ErrInvalidSignature   = errors.New("directory: invalid signature")
	ErrStaleTimestamp     = errors.New("directory: timestamp outside freshness window")
	ErrKeyRotationInvalid = errors.New("directory: invalid key rotation")
	ErrUnexpectedResponse = errors.New("directory: unexpected server response")
)

// HTTPError represents a non-2xx response from the directory HTTP API.
type HTTPError struct {
	StatusCode int
	Detail     string
	Code       string
}

func (e *HTTPError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("directory http %d: %s", e.StatusCode, e.Detail)
	}
	if e.Code != "" {
		return fmt.Sprintf("directory http %d: %s", e.StatusCode, e.Code)
	}
	return fmt.Sprintf("directory http %d", e.StatusCode)
}

// Option configures a Client.
type Option func(*Client)

// WithInsecureSkipVerify disables TLS certificate verification (for local dev HTTPS).
func WithInsecureSkipVerify(skip bool) Option {
	return func(c *Client) {
		c.insecureSkipVerify = skip
	}
}

// WithHTTPClient overrides the underlying HTTP client.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.httpClient = hc
		}
	}
}

// WithBackoff configures WebSocket reconnect backoff bounds.
func WithBackoff(min, max time.Duration) Option {
	return func(c *Client) {
		if min > 0 {
			c.backoffMin = min
		}
		if max >= min && max > 0 {
			c.backoffMax = max
		}
	}
}

// WithFreshnessWindow overrides the ±60s timestamp freshness window (§2.6).
func WithFreshnessWindow(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.freshnessWindow = d
		}
	}
}

// WithClock overrides the clock used for timestamp generation and freshness checks.
func WithClock(now func() time.Time) Option {
	return func(c *Client) {
		if now != nil {
			c.now = now
		}
	}
}

// Client is a Himeko directory HTTP + WSS client bound to a normalized origin.
type Client struct {
	origin             string
	wsURL              string
	insecureSkipVerify bool
	httpClient         *http.Client
	backoffMin         time.Duration
	backoffMax         time.Duration
	freshnessWindow    time.Duration
	now                func() time.Time
}

// NewClient constructs a directory Client for the given origin URL.
func NewClient(origin string, opts ...Option) (*Client, error) {
	norm, err := hcrypto.NormalizeOrigin(origin)
	if err != nil {
		return nil, err
	}
	c := &Client{
		origin:          norm,
		wsURL:           toWSURL(norm),
		backoffMin:      defaultBackoffMin,
		backoffMax:      defaultBackoffMax,
		freshnessWindow: defaultFreshnessWindow,
		now:             time.Now,
	}
	for _, opt := range opts {
		opt(c)
	}
	if c.httpClient == nil {
		tr := &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: c.insecureSkipVerify,
			},
		}
		c.httpClient = &http.Client{
			Timeout:   defaultHTTPTimeout,
			Transport: tr,
		}
	}
	return c, nil
}

func toWSURL(httpOrigin string) string {
	if strings.HasPrefix(httpOrigin, "https://") {
		return "wss://" + strings.TrimPrefix(httpOrigin, "https://") + "/ws"
	}
	return "ws://" + strings.TrimPrefix(httpOrigin, "http://") + "/ws"
}

// Origin returns the normalized directory origin string.
func (c *Client) Origin() string {
	return c.origin
}

// RegisterResult holds the server-confirmed username and public key.
type RegisterResult struct {
	Username  string            `json:"username"`
	PublicKey ed25519.PublicKey `json:"public_key"`
}

// Rotation represents a dual-signed key rotation statement (§1.3, §2.2).
type Rotation struct {
	OldPublicKey ed25519.PublicKey `json:"old_public_key"`
	NewPublicKey ed25519.PublicKey `json:"new_public_key"`
	Timestamp    uint64            `json:"timestamp"`
	SigOld       []byte            `json:"sig_old"`
	SigNew       []byte            `json:"sig_new"`
}

// UserLookup holds the response from GET /users/{username} (§2.2).
type UserLookup struct {
	Username  string            `json:"username"`
	PublicKey ed25519.PublicKey `json:"public_key"`
	Rotation  *Rotation         `json:"rotation"`
}

type registerChallengeReq struct {
	Username  string `json:"username"`
	PublicKey string `json:"public_key"`
}

type registerChallengeResp struct {
	Nonce     string `json:"nonce"`
	ExpiresAt int64  `json:"expires_at"`
}

type registerReq struct {
	Username  string `json:"username"`
	PublicKey string `json:"public_key"`
	Nonce     string `json:"nonce"`
	Signature string `json:"signature"`
}

type rotateKeyReq struct {
	Username     string `json:"username"`
	NewPublicKey string `json:"new_public_key"`
	Timestamp    uint64 `json:"timestamp"`
	SigOld       string `json:"sig_old"`
	SigNew       string `json:"sig_new"`
}

type listUsersResp struct {
	Users []string `json:"users"`
}

// Register performs the two-step challenge-response registration flow (§2.1).
func (c *Client) Register(ctx context.Context, username string, priv ed25519.PrivateKey) (*RegisterResult, error) {
	normUser, err := hcrypto.NormalizeUsername(username)
	if err != nil {
		return nil, err
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, hcrypto.ErrInvalidPrivateKey
	}
	pub := priv.Public().(ed25519.PublicKey)
	pubB64 := hcrypto.EncodeBase64(pub)

	var chal registerChallengeResp
	err = c.doJSON(ctx, http.MethodPost, "/register/challenge", registerChallengeReq{
		Username:  normUser,
		PublicKey: pubB64,
	}, http.StatusOK, &chal)
	if err != nil {
		return nil, err
	}

	nonce, err := hcrypto.DecodeBase64(chal.Nonce)
	if err != nil || len(nonce) != hcrypto.NonceSize {
		return nil, fmt.Errorf("%w: invalid challenge nonce", ErrUnexpectedResponse)
	}

	sig, err := hcrypto.SignRegister(priv, c.origin, normUser, pub, nonce)
	if err != nil {
		return nil, err
	}

	var out RegisterResult
	err = c.doJSON(ctx, http.MethodPost, "/register", registerReq{
		Username:  normUser,
		PublicKey: pubB64,
		Nonce:     chal.Nonce,
		Signature: hcrypto.EncodeBase64(sig),
	}, http.StatusCreated, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// LookupUser fetches a user's registered public key and optional latest rotation (§2.2).
func (c *Client) LookupUser(ctx context.Context, username string) (*UserLookup, error) {
	normUser, err := hcrypto.NormalizeUsername(username)
	if err != nil {
		return nil, err
	}
	var out UserLookup
	if err := c.doJSON(ctx, http.MethodGet, "/users/"+url.PathEscape(normUser), nil, http.StatusOK, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListUsers returns the optional directory username listing (§2.2).
func (c *Client) ListUsers(ctx context.Context) ([]string, error) {
	var resp listUsersResp
	if err := c.doJSON(ctx, http.MethodGet, "/users", nil, http.StatusOK, &resp); err != nil {
		return nil, err
	}
	return resp.Users, nil
}

// RotateKey submits a dual-signed key rotation statement to POST /rotate-key (§2.3).
// If timestamp is 0, the current Unix timestamp in seconds is used.
func (c *Client) RotateKey(ctx context.Context, username string, oldPriv, newPriv ed25519.PrivateKey, timestamp uint64) (*UserLookup, error) {
	normUser, err := hcrypto.NormalizeUsername(username)
	if err != nil {
		return nil, err
	}
	if len(oldPriv) != ed25519.PrivateKeySize || len(newPriv) != ed25519.PrivateKeySize {
		return nil, hcrypto.ErrInvalidPrivateKey
	}
	if timestamp == 0 {
		timestamp = uint64(c.now().Unix())
	}
	newPub := newPriv.Public().(ed25519.PublicKey)

	sigOld, sigNew, err := hcrypto.SignKeyRotate(oldPriv, newPriv, c.origin, normUser, timestamp)
	if err != nil {
		return nil, err
	}

	var out UserLookup
	err = c.doJSON(ctx, http.MethodPost, "/rotate-key", rotateKeyReq{
		Username:     normUser,
		NewPublicKey: hcrypto.EncodeBase64(newPub),
		Timestamp:    timestamp,
		SigOld:       hcrypto.EncodeBase64(sigOld),
		SigNew:       hcrypto.EncodeBase64(sigNew),
	}, http.StatusOK, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody any, wantStatus int, dst any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.origin+path, bodyReader)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != wantStatus {
		httpErr := &HTTPError{StatusCode: resp.StatusCode}
		var errPayload struct {
			Detail  string `json:"detail"`
			Message string `json:"message"`
			Code    string `json:"code"`
		}
		if json.Unmarshal(raw, &errPayload) == nil {
			httpErr.Code = errPayload.Code
			if errPayload.Detail != "" {
				httpErr.Detail = errPayload.Detail
			} else {
				httpErr.Detail = errPayload.Message
			}
		}
		if httpErr.Detail == "" && len(raw) > 0 {
			httpErr.Detail = strings.TrimSpace(string(raw))
		}
		return httpErr
	}
	if dst != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, dst); err != nil {
			return fmt.Errorf("%w: %v", ErrUnexpectedResponse, err)
		}
	}
	return nil
}

// VerifyContactRequest verifies the signature of an incoming ContactRequestEvent (§2.5).
func (c *Client) VerifyContactRequest(toUser string, ev ContactRequestEvent) error {
	if !hcrypto.VerifyContactRequest(ev.PublicKey, c.origin, ev.RequestID, ev.From, toUser, ev.Timestamp, ev.Signature) {
		return ErrInvalidSignature
	}
	return nil
}

// VerifyContactAccept verifies the signature of an incoming ContactAcceptEvent (§2.5).
func (c *Client) VerifyContactAccept(toUser string, ev ContactAcceptEvent) error {
	if !hcrypto.VerifyContactAccept(ev.PublicKey, c.origin, ev.RequestID, ev.From, toUser, ev.Timestamp, ev.Signature) {
		return ErrInvalidSignature
	}
	return nil
}

func (c *Client) checkFreshness(ts uint64) error {
	nowSec := c.now().Unix()
	diff := nowSec - int64(ts)
	if diff < 0 {
		diff = -diff
	}
	if time.Duration(diff)*time.Second > c.freshnessWindow {
		return ErrStaleTimestamp
	}
	return nil
}

// VerifyConnectOffer checks timestamp freshness (±60s) and signature validity
// against the sender's pinned Ed25519 public key (§2.6).
func (c *Client) VerifyConnectOffer(pinnedPub ed25519.PublicKey, toUser string, ev ConnectOfferEvent) error {
	if err := c.checkFreshness(ev.Timestamp); err != nil {
		return err
	}
	if !hcrypto.VerifyConnectOffer(pinnedPub, c.origin, ev.SessionID, ev.From, toUser, ev.Timestamp, ev.ICEUfrag, ev.ICEPwd, ev.Candidates, ev.Signature) {
		return ErrInvalidSignature
	}
	return nil
}

// VerifyConnectAnswer checks timestamp freshness (±60s) and signature validity
// against the sender's pinned Ed25519 public key (§2.6).
func (c *Client) VerifyConnectAnswer(pinnedPub ed25519.PublicKey, toUser string, ev ConnectAnswerEvent) error {
	if err := c.checkFreshness(ev.Timestamp); err != nil {
		return err
	}
	if !hcrypto.VerifyConnectAnswer(pinnedPub, c.origin, ev.SessionID, ev.From, toUser, ev.Timestamp, ev.ICEUfrag, ev.ICEPwd, ev.Candidates, ev.Signature) {
		return ErrInvalidSignature
	}
	return nil
}

// VerifyConnectReject checks timestamp freshness (±60s) and signature validity
// against the sender's pinned Ed25519 public key (§2.6).
func (c *Client) VerifyConnectReject(pinnedPub ed25519.PublicKey, toUser string, ev ConnectRejectEvent) error {
	if err := c.checkFreshness(ev.Timestamp); err != nil {
		return err
	}
	if !hcrypto.VerifyConnectReject(pinnedPub, c.origin, ev.SessionID, ev.From, toUser, ev.Timestamp, ev.Reason, ev.Signature) {
		return ErrInvalidSignature
	}
	return nil
}

// VerifyPeerKeyRotated validates a dual-signed rotation against the currently
// pinned public key and previous rotation timestamp (§1.3).
func (c *Client) VerifyPeerKeyRotated(pinnedOldPub ed25519.PublicKey, lastRotationTS uint64, ev PeerKeyRotatedEvent) error {
	return c.VerifyUserRotation(pinnedOldPub, lastRotationTS, ev.Username, ev.Rotation)
}

// VerifyUserRotation validates a Rotation statement returned by LookupUser or WSS (§1.3).
func (c *Client) VerifyUserRotation(pinnedOldPub ed25519.PublicKey, lastRotationTS uint64, username string, rot Rotation) error {
	if len(pinnedOldPub) != ed25519.PublicKeySize || !bytes.Equal(pinnedOldPub, rot.OldPublicKey) {
		return ErrKeyRotationInvalid
	}
	if rot.Timestamp <= lastRotationTS {
		return ErrKeyRotationInvalid
	}
	if !hcrypto.VerifyKeyRotate(pinnedOldPub, rot.NewPublicKey, c.origin, username, rot.Timestamp, rot.SigOld, rot.SigNew) {
		return ErrKeyRotationInvalid
	}
	return nil
}
