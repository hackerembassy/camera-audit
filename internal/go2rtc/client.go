package go2rtc

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"xkem.am/camera-audit/internal/model"
)

type Client struct {
	streamsURL string
	dotURL     string
	username   string
	password   string
	http       *http.Client
}

func New(base, username, password string) *Client {
	streamsURL, dotURL := endpoints(base)
	return &Client{
		streamsURL: streamsURL,
		dotURL:     dotURL,
		username:   username,
		password:   password,
		http:       &http.Client{Timeout: 5 * time.Second},
	}
}

func endpoints(base string) (streamsURL, dotURL string) {
	base = strings.TrimRight(base, "/")
	switch {
	case strings.HasSuffix(base, "/api/go2rtc"):
		// Frigate exposes a narrow, sanitized JSON proxy. It does not expose the
		// go2rtc DOT graph, so dotURL will predictably be unavailable in this mode.
		return base + "/streams", base + "/streams.dot"
	case strings.HasSuffix(base, "/api"):
		return base + "/streams", base + "/streams.dot"
	default:
		return base + "/api/streams", base + "/api/streams.dot"
	}
}

func (c *Client) Streams(ctx context.Context) (map[string]model.Stream, error) {
	var out map[string]model.Stream
	if err := c.getJSON(ctx, c.streamsURL, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// go2rtc's DOT connection titles may contain complete source URLs, FFmpeg
// arguments and arbitrary credentials. Only copy the known graph structure;
// never attempt to guess which pieces of a source URL are secrets.
var (
	dotNode        = regexp.MustCompile(`^([0-9]+) \[group=(producer|consumer|node), label=("(?:\\.|[^"\\])*"), title=("(?:\\.|[^"\\])*")\];$`)
	dotHost        = regexp.MustCompile(`^("(?:\\.|[^"\\])*") \[group=host\];$`)
	dotEdge        = regexp.MustCompile(`^([0-9]+|"(?:\\.|[^"\\])*") -> ([0-9]+|"(?:\\.|[^"\\])*") \[label=("(?:\\.|[^"\\])*")\];$`)
	dotSafeLabel   = regexp.MustCompile(`^[a-zA-Z0-9_.:+% -]*$`)
	dotFormatLabel = regexp.MustCompile(`^[a-zA-Z0-9_.+-]*(?:/[a-zA-Z0-9_.+-]+)*$`)
)

func safeDOTLabel(raw string) bool {
	s, err := strconv.Unquote(raw)
	return err == nil && dotSafeLabel.MatchString(s)
}

func safeDOTFormat(raw string) bool {
	s, err := strconv.Unquote(raw)
	return err == nil && dotFormatLabel.MatchString(s)
}

func sanitizeDOT(dot string) (string, error) {
	if strings.TrimSpace(dot) == "digraph {}" {
		return "digraph {}\n", nil
	}
	lines := strings.Split(strings.TrimSpace(dot), "\n")
	if len(lines) < 2 || strings.TrimSpace(lines[0]) != "digraph {" || strings.TrimSpace(lines[len(lines)-1]) != "}" {
		return "", fmt.Errorf("unrecognized go2rtc DOT graph")
	}
	var out strings.Builder
	out.WriteString("digraph {\n")
	for _, raw := range lines[1 : len(lines)-1] {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if match := dotNode.FindStringSubmatch(line); match != nil && safeDOTFormat(match[3]) {
			fmt.Fprintf(&out, "%s [group=%s, label=%s];\n", match[1], match[2], match[3])
		} else if match := dotHost.FindStringSubmatch(line); match != nil && safeDOTLabel(match[1]) {
			out.WriteString(line + "\n")
		} else if match := dotEdge.FindStringSubmatch(line); match != nil && safeDOTLabel(match[3]) &&
			(!strings.HasPrefix(match[1], `"`) || safeDOTLabel(match[1])) && (!strings.HasPrefix(match[2], `"`) || safeDOTLabel(match[2])) {
			out.WriteString(line + "\n")
		} else {
			return "", fmt.Errorf("unrecognized go2rtc DOT statement")
		}
	}
	out.WriteString("}\n")
	return out.String(), nil
}

func (c *Client) SanitizedDOT(ctx context.Context) (string, error) {
	req, err := c.newRequest(ctx, c.dotURL)
	if err != nil {
		return "", err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("go2rtc DOT returned %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, (4<<20)+1))
	if err != nil {
		return "", err
	}
	if len(b) > 4<<20 {
		return "", fmt.Errorf("go2rtc DOT exceeds size limit")
	}
	return sanitizeDOT(string(b))
}

func (c *Client) getJSON(ctx context.Context, url string, dst any) error {
	req, err := c.newRequest(ctx, url)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("go2rtc streams returned %s", resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(dst)
}

func (c *Client) newRequest(ctx context.Context, url string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if c.username != "" {
		req.SetBasicAuth(c.username, c.password)
	}
	return req, nil
}
