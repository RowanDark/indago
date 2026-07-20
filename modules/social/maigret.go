package social

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/RowanDark/indago/pkg/module"
	"github.com/RowanDark/indago/pkg/result"
)

type maigretReport struct {
	Username string                       `json:"username"`
	Sites    map[string]maigretSiteResult `json:"sites"`
}

type maigretSiteResult struct {
	Status     string `json:"status"`
	URLUser    string `json:"url_user"`
	HTTPStatus int    `json:"http_status"`
}

type MaigretSource struct {
	binaryPath string
}

func NewMaigret() *MaigretSource {
	path, _ := exec.LookPath("maigret")
	return &MaigretSource{binaryPath: path}
}

func (m *MaigretSource) Name() string   { return "maigret" }
func (m *MaigretSource) Module() string { return "social" }
func (m *MaigretSource) Accepts() []module.InputType {
	return []module.InputType{result.TypeUsername}
}
func (m *MaigretSource) RequiresKey() bool { return false }
func (m *MaigretSource) IsPassive() bool   { return false }

func (m *MaigretSource) Run(ctx context.Context, inputType module.InputType, value string) ([]result.Result, error) {
	if m.binaryPath == "" {
		return nil, nil
	}

	username := value

	tmpDir, err := os.MkdirTemp("", "indago-maigret-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	cmd := exec.CommandContext(ctx, m.binaryPath,
		username,
		"--json", "simple",
		"--no-color",
		"--folderoutput", tmpDir,
		"--timeout", "10",
	)

	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// Non-zero exit from maigret is not necessarily a failure.
	}

	reportPath := filepath.Join(tmpDir, "maigret_"+username+"_simple.json")
	if _, err := os.Stat(reportPath); os.IsNotExist(err) {
		matches, _ := filepath.Glob(tmpDir + "/maigret_*_simple.json")
		if len(matches) == 0 {
			return nil, nil
		}
		reportPath = matches[0]
	}

	data, err := os.ReadFile(reportPath)
	if err != nil {
		return nil, err
	}

	var report maigretReport
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, err
	}

	var found []result.Result
	for siteName, siteData := range report.Sites {
		if siteData.Status != "Claimed" {
			continue
		}
		r := result.New(result.TypeProfile, siteName, "maigret", "social").
			WithConfidence(result.ConfidenceMedium).
			WithMeta("url", siteData.URLUser).
			WithMeta("http_status", siteData.HTTPStatus).
			WithMeta("username", username).
			WithTags("account-found", "maigret")
		found = append(found, r)
	}
	return found, nil
}
