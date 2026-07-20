package identity

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/RowanDark/indago/pkg/module"
	"github.com/RowanDark/indago/pkg/result"
)

type EmailrepSource struct {
	client *http.Client
}

func NewEmailrep() *EmailrepSource {
	return &EmailrepSource{
		client: &http.Client{Timeout: 10 * time.Second},
	}
}

func (e *EmailrepSource) Name() string   { return "emailrep" }
func (e *EmailrepSource) Module() string { return "identity" }
func (e *EmailrepSource) Accepts() []module.InputType {
	return []module.InputType{result.TypeEmail}
}
func (e *EmailrepSource) RequiresKey() bool { return false }
func (e *EmailrepSource) IsPassive() bool   { return true }

type emailrepResponse struct {
	Email      string         `json:"email"`
	Reputation string         `json:"reputation"`
	Suspicious bool           `json:"suspicious"`
	References int            `json:"references"`
	Details    emailrepDetails `json:"details"`
}

type emailrepDetails struct {
	Blacklisted             bool     `json:"blacklisted"`
	MaliciousActivity       bool     `json:"malicious_activity"`
	CredentialsLeaked       bool     `json:"credentials_leaked"`
	CredentialsLeakedRecent bool     `json:"credentials_leaked_recent"`
	DataBreach              bool     `json:"data_breach"`
	FirstSeen               string   `json:"first_seen"`
	LastSeen                string   `json:"last_seen"`
	DomainExists            bool     `json:"domain_exists"`
	DomainReputation        string   `json:"domain_reputation"`
	Disposable              bool     `json:"disposable"`
	Deliverable             bool     `json:"deliverable"`
	FreeProvider            bool     `json:"free_provider"`
	Spam                    bool     `json:"spam"`
	Spoofable               bool     `json:"spoofable"`
	ValidMX                 bool     `json:"valid_mx"`
	Profiles                []string `json:"profiles"`
}

func (e *EmailrepSource) Run(ctx context.Context, inputType module.InputType, value string) ([]result.Result, error) {
	endpoint := "https://emailrep.io/" + url.PathEscape(value)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("emailrep: build request: %w", err)
	}
	req.Header.Set("User-Agent", "indago-osint/1.0")

	resp, err := e.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("emailrep: request: %w", err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		// continue
	case http.StatusBadRequest:
		return nil, fmt.Errorf("emailrep: invalid email format")
	case http.StatusUnauthorized:
		return nil, fmt.Errorf("emailrep: missing or blocked User-Agent")
	case http.StatusTooManyRequests:
		return nil, fmt.Errorf("emailrep: rate limited (1000/day free tier)")
	default:
		return nil, fmt.Errorf("emailrep: status %d", resp.StatusCode)
	}

	var data emailrepResponse
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return nil, fmt.Errorf("emailrep: decode response: %w", err)
	}

	r := result.New(result.TypeEmail, value, "emailrep", "identity").
		WithConfidence(confidenceFromReputation(data.Reputation)).
		WithMeta("reputation", data.Reputation).
		WithMeta("suspicious", data.Suspicious).
		WithMeta("references", data.References).
		WithMeta("credentials_leaked", data.Details.CredentialsLeaked).
		WithMeta("data_breach", data.Details.DataBreach).
		WithMeta("first_seen", data.Details.FirstSeen).
		WithMeta("last_seen", data.Details.LastSeen).
		WithMeta("deliverable", data.Details.Deliverable).
		WithMeta("disposable", data.Details.Disposable).
		WithMeta("free_provider", data.Details.FreeProvider).
		WithMeta("profiles", data.Details.Profiles)

	if data.Details.CredentialsLeaked {
		r = r.WithTags("credentials-leaked")
	}
	if data.Details.CredentialsLeakedRecent {
		r = r.WithTags("credentials-leaked-recent")
	}
	if data.Details.Blacklisted {
		r = r.WithTags("blacklisted")
	}
	if data.Suspicious {
		r = r.WithTags("suspicious")
	}
	if data.Details.Disposable {
		r = r.WithTags("disposable")
	}

	results := []result.Result{r}

	for _, platform := range data.Details.Profiles {
		results = append(results,
			result.New(result.TypeProfile, platform, "emailrep", "identity").
				WithConfidence(result.ConfidenceLow).
				WithMeta("email", value).
				WithTags("platform-presence"),
		)
	}

	return results, nil
}

func confidenceFromReputation(rep string) result.Confidence {
	switch rep {
	case "high":
		return result.ConfidenceHigh
	case "medium":
		return result.ConfidenceMedium
	default:
		return result.ConfidenceLow
	}
}
