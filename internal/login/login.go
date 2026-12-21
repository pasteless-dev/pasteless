// Package login is the client of `pasteless login` (ADR 0046, design 5.10). It links
// the device key to an account of the server, and then claims the personal
// organization (ADR 0060). The server gives the client no token.
package login

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/protocol"
)

// Server is the one server domain name of the client (design 4.9). Nothing else in the
// code names it.
const Server = "pasteless.dev"

const (
	maxBody     = 1 << 20
	maxInterval = 300 // seconds: a server that asks for more is wrong
	maxID       = 256
)

// Options are the settings of `pasteless login`.
type Options struct {
	DataDir string
	Server  string       // "": Server. A host name, with a port if there is one
	Client  *http.Client // nil: a client with a time limit of 30 seconds
	Out     io.Writer
	Sleep   func(ctx context.Context, d time.Duration) error // nil: wait
	Now     func() time.Time
}

func (o *Options) host() string {
	if o.Server != "" {
		return o.Server
	}
	return Server
}

func (o *Options) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

func (o *Options) sleep(ctx context.Context, d time.Duration) error {
	if o.Sleep != nil {
		return o.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

type challengeAnswer struct {
	Challenge string    `json:"challenge"`
	Expires   time.Time `json:"expires"`
}

type startAnswer struct {
	Login    string    `json:"login"`
	URL      string    `json:"url"`
	Code     string    `json:"code"`
	Interval int       `json:"interval"`
	Expires  time.Time `json:"expires"`
}

type statusAnswer struct {
	Status  string    `json:"status"`
	Name    string    `json:"name"`
	Expires time.Time `json:"expires"`
}

// Run does the login of ADR 0046. It prints the URL and the code, and waits until the user
// has signed in on the server.
func Run(ctx context.Context, o Options) error {
	dir, err := store.DataDir(o.DataDir)
	if err != nil {
		return err
	}
	st, err := store.Open(dir, false)
	if err != nil {
		return err
	}
	id, err := store.LoadIdentity(st)
	if err != nil {
		return fmt.Errorf("no keyring in %s: run pasteless first (%w)", dir, err)
	}
	name := "device"
	if d, ok := id.User.Latest().Device(id.Device.KeyID()); ok {
		name = d.Name
	}
	c := &client{o: &o, base: "https://" + o.host()}
	if o.Client != nil {
		c.http = o.Client
	} else {
		c.http = &http.Client{Timeout: 30 * time.Second}
	}

	var ch challengeAnswer
	if _, err := c.do(ctx, http.MethodGet, "/v1/challenge", nil, &ch); err != nil {
		return err
	}
	pub, _ := id.Device.PublicKeys()
	msg := protocol.NewLogin(o.host(), ch.Challenge, pub, name)
	env, err := protocol.SignMessage(msg, id.Device.Signer())
	if err != nil {
		return err // for example a challenge that is not 32 bytes
	}
	body, err := json.Marshal(env)
	if err != nil {
		return err
	}
	var s startAnswer
	if _, err := c.do(ctx, http.MethodPost, "/v1/login", body, &s); err != nil {
		return err
	}
	if err := s.check(); err != nil {
		return err
	}
	fmt.Fprintf(o.Out, "Open this page, and type the code:\n\n  %s\n\n  code    %s\n\nThe next page must show:\n  device  %s\n  key     %s\n\n"+
		"Compare them with this text. Continue only if you started this login.\n",
		s.URL, plain(s.Code), plain(name), strings.TrimPrefix(string(id.Device.KeyID()), "mldsa44:")[:16])
	if err := c.poll(ctx, &s); err != nil {
		return err
	}
	return c.claim(ctx, id)
}

// check refuses an answer that the client cannot use. The page of the login must be https:
// the client never shows a code for another kind of page.
func (s *startAnswer) check() error {
	u, err := url.Parse(s.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("the server gave a login page that is not an https URL")
	}
	if s.Login == "" || len(s.Login) > maxID || strings.ContainsAny(s.Login, "/?#% \t\r\n") {
		return errors.New("the server gave a bad login id")
	}
	if s.Code == "" || s.Interval < 1 || s.Interval > maxInterval || s.Expires.IsZero() {
		return errors.New("the server gave a bad login answer")
	}
	return nil
}

func (c *client) poll(ctx context.Context, s *startAnswer) error {
	every := time.Duration(s.Interval) * time.Second
	for {
		if err := c.o.sleep(ctx, every); err != nil {
			return err
		}
		if !c.o.now().Before(s.Expires) {
			return errors.New("the login expired: run pasteless login again")
		}
		var st statusAnswer
		code, err := c.do(ctx, http.MethodGet, "/v1/login/"+s.Login, nil, &st)
		if code == http.StatusTooManyRequests {
			continue // too fast: wait the interval again
		}
		if err != nil {
			return err
		}
		switch st.Status {
		case "pending":
		case "denied":
			return errors.New("the login was denied")
		case "expired":
			return errors.New("the login expired: run pasteless login again")
		case "done":
			fmt.Fprintf(c.o.Out, "This device is linked to the account %s until %s.\n",
				plain(st.Name), st.Expires.UTC().Format("2006-01-02 15:04 UTC"))
			return nil
		default:
			return errors.New("the server gave an unknown login status")
		}
	}
}

type client struct {
	o    *Options
	base string
	http *http.Client
}

// do sends a request, and reads a JSON answer strictly into out. It returns the HTTP status
// code. A status other than 200 is an error, and the text of the server is not shown: it
// is not trusted.
func (c *client) do(ctx context.Context, method, path string, body []byte, out any) (int, error) {
	resp, err := c.request(ctx, method, path, body)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, fmt.Errorf("the server %s answered HTTP %d", c.o.host(), resp.StatusCode)
	}
	b, err := readAnswer(resp)
	if err != nil {
		return resp.StatusCode, err
	}
	if err := protocol.Decode(b, out); err != nil {
		return resp.StatusCode, fmt.Errorf("the server gave a bad answer: %w", err)
	}
	return resp.StatusCode, nil
}

// request sends a request to the server. The caller closes the body of the answer.
func (c *client) request(ctx context.Context, method, path string, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("the server %s: %w", c.o.host(), err)
	}
	return resp, nil
}

// readAnswer reads the body of an answer, at most maxBody bytes.
func readAnswer(resp *http.Response) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(b) > maxBody {
		return nil, errors.New("the server gave a bad answer")
	}
	return b, nil
}

// claim tells the server about the personal organization (ADR 0060). It sends version 1
// of the organization and the user chain, with a claim that a device key signs. The
// server answers 201 when it made the organization and 409 when it knew it already.
func (c *client) claim(ctx context.Context, id *store.Identity) error {
	var ch challengeAnswer
	if _, err := c.do(ctx, http.MethodGet, "/v1/challenge", nil, &ch); err != nil {
		return err
	}
	pin := id.Org.Pin()
	env, err := protocol.SignMessage(protocol.NewClaim(c.o.host(), ch.Challenge, pin), id.Device.Signer())
	if err != nil {
		return err
	}
	body, err := json.Marshal(protocol.ClaimBody{Claim: env, Org: id.Org.Envelopes()[0], User: id.User.Envelopes()})
	if err != nil {
		return err
	}
	resp, err := c.request(ctx, http.MethodPut, "/v1/orgs/"+string(pin), body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusCreated || resp.StatusCode == http.StatusConflict {
		fmt.Fprintln(c.o.Out, "The server knows your personal organization.")
		return nil
	}
	return c.claimRefused(resp)
}

// claimRefused makes the error for an answer to the claim that is not 201 or 409. The
// client shows the text of the server only for a refusal, and with no control character.
func (c *client) claimRefused(resp *http.Response) error {
	var e protocol.ErrorFrame
	b, err := readAnswer(resp)
	if err != nil || protocol.Decode(b, &e) != nil {
		return fmt.Errorf("the server %s answered HTTP %d to the claim of the personal organization",
			c.o.host(), resp.StatusCode)
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized && e.Code == protocol.ErrUnknownKey:
		return errors.New("this device is linked, but the account has another user keyring: " +
			"run pasteless invite --device on a device that you use, and then pasteless join STRING on this machine")
	case resp.StatusCode == http.StatusUnauthorized && e.Code == protocol.ErrLoginExpired:
		return errors.New("the login expired: run pasteless login again")
	case resp.StatusCode == http.StatusForbidden && e.Code == protocol.ErrForbidden:
		return fmt.Errorf("the server refused the personal organization: %s", plain(e.Text))
	}
	return fmt.Errorf("the server %s answered HTTP %d (%s) to the claim of the personal organization",
		c.o.host(), resp.StatusCode, plain(e.Code))
}

// plain shows text of the server with no control character.
func plain(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '?'
		}
		return r
	}, s)
}
