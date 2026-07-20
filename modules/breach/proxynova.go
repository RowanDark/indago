package breach

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/RowanDark/indago/pkg/module"
	"github.com/RowanDark/indago/pkg/result"
	"github.com/RowanDark/indago/pkg/retry"
)

// ProxyNovaSource queries the ProxyNova COMB API — a public search interface
// over the 3.2 billion credential COMB dataset. No API key required.
// Password portions of COMB lines are never stored or emitted.
type ProxyNovaSource struct {
	client *http.Client
}

// NewProxyNova creates a ProxyNovaSource.
func NewProxyNova() *ProxyNovaSource {
	return &ProxyNovaSource{
		client: &http.Client{Timeout: 15 * time.Second},
	}
}

func (p *ProxyNovaSource) Name() string   { return "proxynova" }
func (p *ProxyNovaSource) Module() string { return "breach" }
func (p *ProxyNovaSource) Accepts() []module.InputType {
	return []module.InputType{result.TypeEmail, result.TypeUsername}
}
func (p *ProxyNovaSource) RequiresKey() bool { return false }
func (p *ProxyNovaSource) IsPassive() bool   { return true }

type combResponse struct {
	Count int      `json:"count"`
	Lines []string `json:"lines"`
}

func (p *ProxyNovaSource) Run(ctx context.Context, inputType module.InputType, value string) ([]result.Result, error) {
	endpoint := fmt.Sprintf(
		"https://api.proxynova.com/comb?query=%s&start=0&limit=100",
		url.QueryEscape(value),
	)

	var resp *http.Response
	err := retry.Do(ctx, 3, func() error {
		var reqErr error
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		req.Header.Set("User-Agent", "indago-osint/1.0")
		req.Header.Set("Accept", "application/json")
		resp, reqErr = p.client.Do(req)
		if reqErr != nil {
			return reqErr
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return &retry.StatusError{Code: resp.StatusCode, URL: endpoint}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("proxynova: %w", err)
	}
	defer resp.Body.Close()

	var combResp combResponse
	if err := json.NewDecoder(resp.Body).Decode(&combResp); err != nil {
		return nil, fmt.Errorf("proxynova: decoding response: %w", err)
	}

	if combResp.Count == 0 || len(combResp.Lines) == 0 {
		return nil, nil
	}

	results := []result.Result{
		result.New(result.TypeBreach, "COMB", "proxynova", "breach").
			WithConfidence(result.ConfidenceHigh).
			WithMeta("query", value).
			WithMeta("match_count", combResp.Count).
			WithTags("comb", "credential-exposure"),
	}

	// Emit identity pivots from COMB lines; passwords are discarded entirely.
	seen := map[string]struct{}{}
	for _, line := range combResp.Lines {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) < 1 {
			continue
		}
		identity := strings.ToLower(strings.TrimSpace(parts[0]))
		if identity == "" || identity == strings.ToLower(value) {
			continue
		}
		if _, already := seen[identity]; already {
			continue
		}
		seen[identity] = struct{}{}

		t := result.TypeUsername
		if strings.Contains(identity, "@") {
			t = result.TypeEmail
		}
		results = append(results, result.New(t, identity, "proxynova", "breach").
			WithConfidence(result.ConfidenceLow).
			WithTags("comb-identity"))
	}

	return results, nil
}
