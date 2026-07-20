package network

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
)

type FacebookCTSource struct {
	client *http.Client
}

func NewFacebookCT() *FacebookCTSource {
	return &FacebookCTSource{
		client: &http.Client{Timeout: 15 * time.Second},
	}
}

func (f *FacebookCTSource) Name() string   { return "facebookct" }
func (f *FacebookCTSource) Module() string { return "network" }
func (f *FacebookCTSource) Accepts() []module.InputType {
	return []module.InputType{result.TypeDomain}
}
func (f *FacebookCTSource) RequiresKey() bool { return false }
func (f *FacebookCTSource) IsPassive() bool   { return true }

type fbctResponse struct {
	Data   []fbctCert  `json:"data"`
	Paging *fbctPaging `json:"paging"`
}

type fbctCert struct {
	Domains        []string `json:"domains"`
	IssuerName     string   `json:"issuer_name"`
	NotBefore      string   `json:"not_before"`
	NotAfter       string   `json:"not_after"`
	CertHashSHA256 string   `json:"cert_hash_sha256"`
}

type fbctPaging struct {
	Next string `json:"next"`
}

func (f *FacebookCTSource) Run(ctx context.Context, inputType module.InputType, value string) ([]result.Result, error) {
	params := url.Values{}
	params.Set("query", value)
	params.Set("fields", "domains,issuer_name,not_before,not_after,cert_hash_sha256")
	params.Set("limit", "100")

	endpoint := "https://graph.facebook.com/certificates?" + params.Encode()

	seen := make(map[string]struct{})
	var results []result.Result

	for page := 0; page < 3; page++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, fmt.Errorf("facebookct: build request: %w", err)
		}
		req.Header.Set("User-Agent", "indago-osint/1.0")

		resp, err := f.client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("facebookct: request: %w", err)
		}

		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, fmt.Errorf("facebookct: status %d", resp.StatusCode)
		}

		var fbResp fbctResponse
		if err := json.NewDecoder(resp.Body).Decode(&fbResp); err != nil {
			resp.Body.Close()
			return nil, fmt.Errorf("facebookct: decode response: %w", err)
		}
		resp.Body.Close()

		if len(fbResp.Data) == 0 {
			break
		}

		for _, cert := range fbResp.Data {
			for _, domain := range cert.Domains {
				domain = strings.ToLower(strings.TrimSpace(domain))
				if domain == "" {
					continue
				}
				if _, already := seen[domain]; already {
					continue
				}
				seen[domain] = struct{}{}

				r := result.New(result.TypeDomain, domain, "facebookct", "network").
					WithConfidence(result.ConfidenceHigh).
					WithMeta("issuer", cert.IssuerName).
					WithMeta("not_before", cert.NotBefore).
					WithMeta("not_after", cert.NotAfter).
					WithMeta("cert_hash", cert.CertHashSHA256).
					WithTags("cert-transparency", "facebook-ct")

				results = append(results, r)
			}
		}

		if fbResp.Paging == nil || fbResp.Paging.Next == "" {
			break
		}
		endpoint = fbResp.Paging.Next
	}

	return results, nil
}
