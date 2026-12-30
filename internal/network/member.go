package network

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// client talks to the main device.
type client struct {
	http    *http.Client
	address string
}

func newClient(key ed25519.PrivateKey, address string, accept func([]byte) bool) (*client, error) {
	conf, err := tlsConfig(key, accept)
	if err != nil {
		return nil, err
	}
	return &client{address: address, http: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		TLSClientConfig: conf, TLSHandshakeTimeout: 10 * time.Second, IdleConnTimeout: 90 * time.Second, MaxIdleConns: 1,
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

var errRefused = errors.New("the main device refuses this one")

func (c *client) call(ctx context.Context, path string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+c.address+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		text := strings.TrimSpace(cut(string(body), 300))
		if resp.StatusCode == http.StatusForbidden {
			return fmt.Errorf("%w: %s", errRefused, text)
		}
		return fmt.Errorf("the main device answered %s: %s", resp.Status, text)
	}
	return json.Unmarshal(body, out)
}

// Join makes this device a member of the network that a code is for.
func (f Files) Join(ctx context.Context, code Code, info Info) (main string, err error) {
	c, err := f.Load()
	if err != nil {
		return "", err
	}
	if c.Role != "" {
		return "", fmt.Errorf("this device is already in a network, as %s; see perch network leave", c.Role)
	}
	key, err := f.Key()
	if err != nil {
		return "", err
	}
	var mainKey []byte
	cl, err := newClient(key, code.Address, func(k []byte) bool {
		h := sha256.Sum256(k)
		mainKey = bytes.Clone(k)
		return bytes.Equal(h[:], code.keyHash)
	})
	if err != nil {
		return "", err
	}
	defer cl.http.CloseIdleConnections()
	var reply joinReply
	if err := cl.call(ctx, "/v1/join", joinRequest{Secret: code.secret, Info: info}, &reply); err != nil {
		return "", err
	}
	main = cleanName(reply.Main)
	return main, f.Update(func(c *Config) error {
		if c.Role != "" {
			return errors.New("this device joined another network meanwhile")
		}
		now := time.Now()
		*c = Config{Role: RoleMember, Name: cleanName(reply.Name), Address: code.Address, Joined: now,
			Main: &Peer{ID: idOf(mainKey), Name: main, Key: mainKey, Joined: now}}
		return nil
	})
}
