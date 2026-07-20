package social

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/RowanDark/indago/pkg/module"
	"github.com/RowanDark/indago/pkg/result"
)

const sherlockDefaultDataURL = "https://raw.githubusercontent.com/sherlock-project/sherlock/master/sherlock/resources/data.json"

type sherlockSite struct {
	ErrorType string `json:"errorType"`
	URL       string `json:"url"`
	URLMain   string `json:"urlMain"`
	ErrorCode int    `json:"errorCode"`
	ErrorMsg  string `json:"errorMsg"`
}

type SherlockSource struct {
	client  *http.Client
	dataURL string
}

func NewSherlock() *SherlockSource {
	return &SherlockSource{
		client: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		dataURL: sherlockDefaultDataURL,
	}
}

func (s *SherlockSource) Name() string   { return "sherlock" }
func (s *SherlockSource) Module() string { return "social" }
func (s *SherlockSource) Accepts() []module.InputType {
	return []module.InputType{result.TypeUsername}
}
func (s *SherlockSource) RequiresKey() bool { return false }
func (s *SherlockSource) IsPassive() bool   { return false }

func (s *SherlockSource) Run(ctx context.Context, inputType module.InputType, value string) ([]result.Result, error) {
	username := value

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.dataURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "indago-osint/1.0")

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	var sites map[string]sherlockSite
	if err := json.Unmarshal(body, &sites); err != nil {
		return nil, err
	}

	sem := make(chan struct{}, 25)
	results := make(chan result.Result, len(sites))

	var wg sync.WaitGroup
	for siteName, site := range sites {
		wg.Add(1)
		go func(name string, st sherlockSite) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			r := s.probeSherlock(ctx, name, st, username)
			if r != nil {
				results <- *r
			}
		}(siteName, site)
	}

	wg.Wait()
	close(results)

	var found []result.Result
	for r := range results {
		found = append(found, r)
	}
	return found, nil
}

func (s *SherlockSource) probeSherlock(ctx context.Context, siteName string, site sherlockSite, username string) *result.Result {
	resolvedURL := strings.ReplaceAll(site.URL, "{}", username)

	reqCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	client := &http.Client{
		Timeout: 8 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, resolvedURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; indago-osint/1.0)")

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	var hit bool
	switch site.ErrorType {
	case "status_code":
		hit = resp.StatusCode != site.ErrorCode && resp.StatusCode != 0
	case "message":
		bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		if err != nil {
			return nil
		}
		hit = site.ErrorMsg == "" || !strings.Contains(string(bodyBytes), site.ErrorMsg)
	default:
		return nil
	}

	if !hit {
		return nil
	}

	r := result.New(result.TypeProfile, siteName, "sherlock", "social").
		WithConfidence(result.ConfidenceMedium).
		WithMeta("url", resolvedURL).
		WithMeta("username", username).
		WithTags("account-found", "sherlock")
	return &r
}
